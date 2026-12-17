#include "command.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <string_view>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

namespace dc24h::operations {

using namespace std::chrono;

namespace {

class Descriptor {
public:
    explicit Descriptor(int value) : value_(value) {}
    ~Descriptor() { close(); }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;

    int get() const { return value_; }
    void close() {
        if (value_ >= 0) {
            ::close(value_);
            value_ = -1;
        }
    }

private:
    int value_;
};

class Child {
public:
    explicit Child(pid_t pid) : pid_(pid) {}
    ~Child() {
        if (!status_) {
            ::kill(-pid_, SIGKILL);
            int status = 0;
            while (::waitpid(pid_, &status, 0) < 0 && errno == EINTR) {}
        }
    }
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;

    std::optional<int> poll() {
        int status = 0;
        if (!status_ && ::waitpid(pid_, &status, WNOHANG) == pid_) {
            status_ = status;
        }
        return status_;
    }

private:
    pid_t pid_;
    std::optional<int> status_;
};
} // namespace

std::optional<std::string> command(std::vector<std::string> args, CommandOptions options) {
    if (args.empty()) {
        return std::nullopt;
    }
    int pipe[2];
    if (::pipe2(pipe, O_CLOEXEC) != 0) {
        return std::nullopt;
    }
    Descriptor input(pipe[0]);
    Descriptor output(pipe[1]);
    std::vector<char*> argv;
    for (auto& arg : args) {
        argv.push_back(arg.data());
    }
    argv.push_back(nullptr);
    auto* environment = environ;
    std::vector<char*> env;
    if (options.environment) {
        for (auto& entry : *options.environment) {
            env.push_back(entry.data());
        }
        env.push_back(nullptr);
        environment = env.data();
    }

    posix_spawn_file_actions_t actions;
    if (::posix_spawn_file_actions_init(&actions) != 0) {
        return std::nullopt;
    }
    posix_spawnattr_t attributes;
    if (::posix_spawnattr_init(&attributes) != 0) {
        ::posix_spawn_file_actions_destroy(&actions);
        return std::nullopt;
    }
    pid_t pid = 0;
    const bool spawned =
        ::posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0 &&
        (options.capture ? ::posix_spawn_file_actions_adddup2(&actions, output.get(), STDOUT_FILENO) :
         ::posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0)) == 0 &&
        ::posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0 &&
        ::posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETPGROUP) == 0 &&
        ::posix_spawnattr_setpgroup(&attributes, 0) == 0 &&
        ::posix_spawnp(&pid, argv.front(), &actions, &attributes, argv.data(), environment) == 0;
    ::posix_spawnattr_destroy(&attributes);
    ::posix_spawn_file_actions_destroy(&actions);
    if (!spawned) {
        return std::nullopt;
    }
    Child child(pid);
    output.close();
    const auto deadline = steady_clock::now() + options.timeout;
    std::string result;
    for (bool eof = false; steady_clock::now() < deadline;) {
        if (eof) {
            if (const auto status = child.poll()) {
                if (!WIFEXITED(*status) || WEXITSTATUS(*status) != 0) {
                    return std::nullopt;
                }
                const auto first = result.find_first_not_of(" \t\r\n");
                return first == result.npos ? std::string{} :
                    result.substr(first, result.find_last_not_of(" \t\r\n") - first + 1);
            }
        }
        pollfd ready{input.get(), POLLIN, 0};
        const auto polled = ::poll(eof ? nullptr : &ready, eof ? 0 : 1, 25);
        if (polled < 0 && errno != EINTR) {
            break;
        }
        if (polled > 0) {
            std::array<char, 4096> buffer{};
            const auto count = ::read(input.get(), buffer.data(), buffer.size());
            if (count < 0 && errno != EINTR) {
                break;
            }
            if (count == 0) {
                eof = true;
            }
            if (count > 0) {
                result.append(buffer.data(), static_cast<std::size_t>(count));
                if (result.size() > 1024 * 1024) {
                    break;
                }
            }
        }
    }
    return std::nullopt;
}

} // namespace dc24h::operations
