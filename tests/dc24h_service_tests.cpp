#include "beta_test_support.hpp"
#include "process_test_command.hpp"
#include "supervisor.hpp"

#include <csignal>
#include <pthread.h>
#include <stdexcept>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace {
using namespace beta_test;
using dc24h::service::Program;

void run_child(const std::string& name, const fs::path& directory) {
    if (name == "account-admin") {
        const auto ready = directory / "hub.ready";
        const auto deadline = std::chrono::steady_clock::now() + 3s;
        while (!fs::exists(ready)) {
            require(std::chrono::steady_clock::now() < deadline, "Hub child did not publish its PID");
            std::this_thread::sleep_for(10ms);
        }
        require(environment("DC24H_WEBADMIN_HUB_PID") == trim(read_file(directory / "hub.pid")),
                "Account-admin did not receive the hub PID");
    }
    write_private_file(directory / (name + ".pid"), std::to_string(::getpid()) + '\n');
    if (name == "hub") {
        write_private_file(directory / "hub.ready", "");
    }
    if (name == "bridge") {
        std::this_thread::sleep_for(250ms);
        write_private_file(directory / "bridge.ready", "");
    }
    if (name == "WebAdmin") {
        require(fs::exists(directory / "bridge.ready"), "WebAdmin started before bridge readiness");
        write_private_file(directory / "web.ready", "");
    }
    std::this_thread::sleep_for(30s);
}

void run_fixture(const fs::path& binary, const fs::path& directory) {
    std::vector<Program> programs;
    for (const std::string name : {"hub", "account-admin", "bridge", "WebAdmin"}) {
        programs.push_back({name, {binary.string(), "--child", name, directory.string()}, directory, {}});
    }
    dc24h::service::supervise(std::move(programs), directory / "auth.pid", {
        [&] { return fs::exists(directory / "bridge.ready"); },
        [&] { return fs::exists(directory / "web.ready"); },
        [&](std::string_view message) {
            const auto sent = directory / "sent";
            write_private_file(sent, message);
            fs::rename(sent, directory / "ready");
        },
    });
}

void scenario(const fs::path& binary, bool child_fails) {
    const TestDirectory directory("dc24h-service");
    const auto pid_file = directory.path / "auth.pid";
    const auto ready = directory.path / "ready";
    const CommandStreams output;
    Child supervisor({binary.string(), "--fixture", directory.path.string()},
                     output.in.get(), output.out.get(), output.err.get());
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (!fs::exists(ready)) {
        require(!supervisor.poll(), output.errors());
        require(std::chrono::steady_clock::now() < deadline, "Supervisor did not publish readiness");
        std::this_thread::sleep_for(25ms);
    }
    contains(read_file(ready), "READY=1");
    const auto auth = std::stoi(read_file(pid_file));
    require(auth == std::stoi(read_file(directory.path / "account-admin.pid")), "Wrong account-admin PID marker");
    std::vector<std::string> pids;
    for (const auto* name : {"hub", "account-admin", "bridge", "WebAdmin"}) {
        pids.push_back(trim(read_file(directory.path / (std::string(name) + ".pid"))));
    }
    require(::kill(child_fails ? auth : supervisor.pid(), SIGTERM) == 0, "Cannot signal service fixture");
    const auto result = output.wait(supervisor, 5s);
    result.expect(child_fails ? 1 : 0);
    if (child_fails) {
        contains(result.err, "account-admin exited on signal " + std::to_string(SIGTERM));
    }
    require(!fs::exists(pid_file), "Supervisor left the PID marker behind");
    for (const auto& pid : pids) {
        require(!fs::exists(fs::path("/proc") / pid), "Supervisor left a child behind");
    }
}

void scenario_exit_during_probe(const fs::path& binary) {
    const TestDirectory directory("dc24h-service-readiness");
    const auto pid_file = directory.path / "auth.pid";
    const auto release = directory.path / "exit";
    bool notified = false;
    std::string diagnostic;
    try {
        dc24h::service::supervise({
            {"hub", {binary.string(), "--child", "hub", directory.path.string()}, directory.path, {}},
            {"account-admin", {binary.string(), "--exit-after-release", release.string()}, directory.path, {}},
        }, pid_file, {
            [] { return true; },
            [&] {
                const auto pid = std::stoi(read_file(pid_file));
                write_private_file(release, "");
                process_test::wait_for([&] {
                    // The supervisor still owns the child and must reap it itself.
                    siginfo_t status{};
                    require(::waitid(P_PID, static_cast<id_t>(pid), &status, WEXITED | WNOHANG | WNOWAIT) == 0,
                            "Cannot inspect the readiness probe child");
                    return status.si_pid != 0;
                }, 3s, "The readiness probe child did not exit");
                return true;
            },
            [&](std::string_view) { notified = true; },
        });
    } catch (const std::runtime_error& error) {
        diagnostic = error.what();
    }
    require(!notified, "Supervisor published readiness for a child that exited during the probe");
    contains(diagnostic, "account-admin exited with code 42");
    require(!fs::exists(pid_file), "Supervisor left the PID marker behind");
}

void run_pre_exec_signal_fixture(const fs::path& binary, const fs::path& directory) {
    // Deliver SIGTERM in the child immediately after fork, before start can reset its handlers.
    require(::pthread_atfork(nullptr, nullptr, [] { (void)::kill(::getpid(), SIGTERM); }) == 0,
            "Cannot install the fork signal fixture");
    dc24h::service::supervise({
        {"hub", {binary.string(), "--child", "hub", directory.string()}, directory, {}},
    }, directory / "auth.pid", {
        [] { return true; },
        [&] {
            require(!fs::exists(directory / "hub.ready"), "Hub executed despite a pre-exec stop signal");
            return false;
        },
        [](std::string_view) {},
    });
}

void scenario_signal_during_fork(const fs::path& binary) {
    const TestDirectory directory("dc24h-service-pre-exec");
    const CommandStreams output;
    Child supervisor({binary.string(), "--pre-exec-signal", directory.path.string()},
                     output.in.get(), output.out.get(), output.err.get());
    const auto result = output.wait(supervisor, 5s);
    result.expect(1);
    contains(result.err, "hub exited on signal " + std::to_string(SIGTERM));
    require(!fs::exists(directory.path / "hub.pid"), "Hub executable ran after a pre-exec stop signal");
}
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        const auto binary = std::filesystem::canonical(argv[0]);
        if (argc == 3 && std::string_view(argv[1]) == "--fixture") {
            run_fixture(binary, argv[2]);
        } else if (argc == 3 && std::string_view(argv[1]) == "--pre-exec-signal") {
            run_pre_exec_signal_fixture(binary, argv[2]);
        } else if (argc == 3 && std::string_view(argv[1]) == "--exit-after-release") {
            process_test::wait_for([&] { return fs::exists(argv[2]); }, 3s, "Readiness probe did not release its child");
            ::_exit(42);
        } else if (argc == 4 && std::string_view(argv[1]) == "--child") {
            run_child(argv[2], argv[3]);
        } else {
            process_test::require(argc == 1, "Usage: dc24h_service_tests");
            scenario(binary, false);
            scenario(binary, true);
            scenario_exit_during_probe(binary);
            scenario_signal_during_fork(binary);
        }
    });
}
