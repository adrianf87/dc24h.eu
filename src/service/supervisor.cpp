#include "supervisor.hpp"

#include "dc24h/storage/file.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <fcntl.h>
#include <stdexcept>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace dc24h::service {
namespace {
using namespace std::chrono_literals;
using storage::FileDescriptor;

volatile std::sig_atomic_t stopping = 0;

void request_stop(int) {
    stopping = 1;
}

class StopSignals {
public:
    StopSignals() {
        stopping = 0;
        struct sigaction action{};
        action.sa_handler = request_stop;
        ::sigemptyset(&action.sa_mask);
        if (::sigaction(SIGTERM, &action, &term_) != 0) {
            throw std::runtime_error("Cannot install service stop handler");
        }
        if (::sigaction(SIGINT, &action, &interrupt_) != 0) {
            ::sigaction(SIGTERM, &term_, nullptr);
            throw std::runtime_error("Cannot install service interrupt handler");
        }
    }

    ~StopSignals() {
        ::sigaction(SIGTERM, &term_, nullptr);
        ::sigaction(SIGINT, &interrupt_, nullptr);
    }

private:
    struct sigaction term_{};
    struct sigaction interrupt_{};
};

std::vector<char*> c_strings(std::vector<std::string>& strings) {
    std::vector<char*> pointers;
    pointers.reserve(strings.size() + 1);
    for (auto& value : strings) {
        pointers.push_back(value.data());
    }
    pointers.push_back(nullptr);
    return pointers;
}

struct Child {
    std::string name;
    pid_t pid;
};

class Children {
public:
    Children(const std::filesystem::path& pid_file, std::size_t capacity) : pid_file_(pid_file) {
        children_.reserve(capacity);
    }

    pid_t start(Program& program) {
        if (program.command.empty()) {
            throw std::runtime_error("Empty service command");
        }
        if (program.name == "account-admin") {
            const auto hub = std::ranges::find(children_, "hub", &Child::name);
            if (hub == children_.end()) {
                throw std::runtime_error("Account service requires the hub process");
            }
            program.environment.push_back("DC24H_WEBADMIN_HUB_PID=" + std::to_string(hub->pid));
        }
        const auto argv = c_strings(program.command);
        const auto env = c_strings(program.environment);

        // A stop can reach the child before it restores the default handlers.
        sigset_t stop_signals{}, previous_mask{};
        ::sigemptyset(&stop_signals);
        ::sigaddset(&stop_signals, SIGTERM);
        ::sigaddset(&stop_signals, SIGINT);
        if (::sigprocmask(SIG_BLOCK, &stop_signals, &previous_mask) != 0) {
            throw std::runtime_error("Cannot block stop signals during service start");
        }
        const auto pid = ::fork();
        if (pid == 0) {
            ::signal(SIGTERM, SIG_DFL);
            ::signal(SIGINT, SIG_DFL);
            ::signal(SIGPIPE, SIG_DFL);
            if (::sigprocmask(SIG_SETMASK, &previous_mask, nullptr) != 0 ||
                ::chdir(program.directory.c_str()) != 0) {
                ::_exit(126);
            }
            ::execve(argv.front(), argv.data(), env.data());
            ::_exit(127);
        }
        if (pid > 0) {
            children_.push_back({std::move(program.name), pid});
        }
        if (::sigprocmask(SIG_SETMASK, &previous_mask, nullptr) != 0) {
            throw std::runtime_error("Cannot restore service stop signals after start");
        }
        if (pid < 0) {
            throw std::runtime_error("Cannot start " + program.name);
        }
        return pid;
    }

    void mark_auth(pid_t pid) {
        const FileDescriptor output(::open(pid_file_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
        if (!output) {
            throw std::runtime_error("Cannot create account-admin PID marker");
        }
        marked_ = true;
        const auto record = std::to_string(pid) + '\n';
        if (::write(output.get(), record.data(), record.size()) != static_cast<ssize_t>(record.size())) {
            throw std::runtime_error("Cannot write account-admin PID marker");
        }
    }

    void check() const {
        for (const auto& child : children_) {
            siginfo_t status{};
            int result;
            do {
                result = ::waitid(P_PID, static_cast<id_t>(child.pid), &status, WEXITED | WNOHANG | WNOWAIT);
            } while (result < 0 && errno == EINTR);
            if (result < 0) {
                throw std::runtime_error("Cannot check " + child.name);
            }
            if (status.si_pid != 0) {
                const char* reason = status.si_code == CLD_EXITED ? " exited with code " : " exited on signal ";
                throw std::runtime_error(child.name + reason + std::to_string(status.si_status));
            }
        }
    }

    ~Children() {
        if (marked_) {
            (void)::unlink(pid_file_.c_str());
        }
        for (auto child = children_.rbegin(); child != children_.rend(); ++child) {
            (void)::kill(child->pid, SIGTERM);
        }
        const auto deadline = std::chrono::steady_clock::now() + 15s;
        for (auto child = children_.rbegin(); child != children_.rend(); ++child) {
            for (;;) {
                const auto status = ::waitpid(child->pid, nullptr, WNOHANG);
                if (status == child->pid || (status < 0 && errno != EINTR)) {
                    break;
                }
                if (std::chrono::steady_clock::now() >= deadline) {
                    (void)::kill(child->pid, SIGKILL);
                    while (::waitpid(child->pid, nullptr, 0) < 0 && errno == EINTR) {}
                    break;
                }
                std::this_thread::sleep_for(20ms);
            }
        }
    }

private:
    const std::filesystem::path& pid_file_;
    std::vector<Child> children_;
    bool marked_ = false;
};
} // namespace

void supervise(std::vector<Program> programs, const std::filesystem::path& auth_pid, const Readiness& readiness) {
    const StopSignals signals;
    Children children(auth_pid, programs.size());
    const auto deadline = std::chrono::steady_clock::now() + 45s;
    const auto wait_for = [&](const std::function<bool()>& probe, const char* error) {
        while (!stopping) {
            children.check();
            if (probe()) {
                if (!stopping) {
                    children.check();
                }
                return !stopping;
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                throw std::runtime_error(error);
            }
            std::this_thread::sleep_for(100ms);
        }
        return false;
    };

    for (auto& program : programs) {
        if (stopping || (program.name == "WebAdmin" && !wait_for(readiness.bridge, "Account bridge did not bind"))) {
            return;
        }
        const bool auth = program.name == "account-admin";
        const auto pid = children.start(program);
        if (auth) {
            children.mark_auth(pid);
        }
    }

    if (wait_for(readiness.webadmin, "Hub and WebAdmin did not become ready")) {
        readiness.notify("READY=1\nSTATUS=Hub and WebAdmin ready");
        while (!stopping) {
            children.check();
            std::this_thread::sleep_for(100ms);
        }
    }
}

} // namespace dc24h::service
