#include "process_test_command.hpp"
#include "renewal.hpp"
#include "debian_guest_fixture.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>

#include <fcntl.h>
#include <unistd.h>

namespace {
using namespace process_test;
namespace tls = dc24h::tls_renewal;

bool env_is(const char* key, std::string_view expected) {
    const auto* value = std::getenv(key);
    return value && value == expected;
}

void replace(std::string& data, std::string_view old, std::string_view replacement) {
    const auto offset = data.find(old);
    require(offset != data.npos, "Could not find timer fixture setting: " + std::string(old));
    data.replace(offset, old.size(), replacement);
}

void write_unit(const fs::path& target, std::string_view body) {
    const Fd file(::open(target.c_str(), O_WRONLY | O_CLOEXEC | O_CREAT | O_EXCL, 0644));
    require(file.get() >= 0, "Cannot create isolated unit " + target.string());
    if (::write(file.get(), body.data(), body.size()) != static_cast<ssize_t>(body.size())) {
        fs::remove(target);
        throw std::runtime_error("Cannot write isolated unit " + target.string());
    }
}

struct TimerHost : tls::Host {
    std::string timer_name;

    std::string systemctl(tls::Arguments args, bool capture, std::chrono::seconds timeout) const override {
        for (auto& arg : args) {
            if (arg == tls::timer) {
                arg = timer_name;
            }
        }
        return Host::systemctl(std::move(args), capture, timeout);
    }
};

void exercise(const fs::path& source) {
    const auto templates = source / "config/tls-renewal";
    const TestDirectory staged("dc24h-ci-tls-units");
    const auto worker = fs::canonical("/proc/self/exe").parent_path() / "dc24h-tls-renewal";
    require(fs::is_regular_file(worker), "Build the native TLS renewal worker before verifying units");
    Arguments verify{"/usr/bin/systemd-analyze", "verify"};
    for (const auto& entry : fs::directory_iterator(templates)) {
        const auto name = entry.path().filename();
        if (!name.native().starts_with("dc24h-")) {
            continue;
        }
        auto unit = read_file(entry.path());
        for (auto offset = unit.find(tls::worker); offset != unit.npos; offset = unit.find(tls::worker, offset + worker.native().size())) {
            unit.replace(offset, std::string_view(tls::worker).size(), worker.native());
        }
        write_unit(staged.path / name, unit);
        verify.push_back((staged.path / name).string());
    }
    std::sort(verify.begin() + 2, verify.end());
    const auto verified = capture(verify, 15s);
    require(verified.status == 0, verified.err);

    const TestDirectory directory("/run/dc24h-ci-tls");
    const auto name = directory.path.filename().string();
    const auto timer = fs::path("/etc/systemd/system") / (name + ".timer");
    const auto service = fs::path("/etc/systemd/system") / (name + ".service");
    const auto fired = directory.path / "fired";
    auto data = read_file(templates / tls::timer);
    replace(data, "dc24h-tls-renewal.service", service.filename().string());
    replace(data, "OnCalendar=*-*-* 03,15:00:00 UTC", "OnCalendar=*-*-* *:*:00/3 UTC");
    replace(data, "RandomizedDelaySec=30min", "RandomizedDelaySec=0\nAccuracySec=1s");
    contains(data, "Persistent=true");

    TimerHost host;
    host.state_dir = directory.path;
    host.timer_name = timer.filename().native();
    bool installed_service = false;
    bool installed_timer = false;
    const auto cleanup = [&] {
        try {
            if (installed_timer) {
                host.systemctl({"disable", "--now", tls::timer}, false, 10s);
                host.systemctl({"clean", "--what=state", tls::timer}, false, 10s);
            }
        } catch (const std::exception& error) {
            std::cerr << "Systemd timer cleanup: " << error.what() << '\n';
        }
        if (installed_timer) {
            fs::remove(timer);
        }
        if (installed_service) {
            fs::remove(service);
        }
        host.systemctl({"daemon-reload"}, false, 10s);
    };
    try {
        write_unit(service, "[Service]\nType=oneshot\nExecStart=/usr/bin/touch " + fired.string() +
            "\nPrivateNetwork=yes\nProtectSystem=strict\nReadWritePaths=" + directory.path.string() + '\n');
        installed_service = true;
        write_unit(timer, data);
        installed_timer = true;
        host.systemctl({"daemon-reload"}, false, 10s);
        const tls::Renewal renewal(host);
        const auto disabled = std::pair<std::string, std::optional<std::int64_t>>{"disabled", std::nullopt};
        require(renewal.schedule() == disabled, "Fixture timer should start disabled");
        renewal.set_schedule("enable");
        renewal.set_schedule("enable");
        const auto link = timer.parent_path() / "timers.target.wants" / timer.filename();
        require(fs::is_symlink(link) && fs::canonical(link) == timer, "Timer was not persistently enabled");

        wait_for([&] {
            const auto [state, due] = renewal.schedule();
            if (state == "active" && due && fs::exists(fired)) {
                return true;
            }
            std::this_thread::sleep_for(250ms);
            return false;
        }, 15s, "Timer did not fire and settle");
        renewal.set_schedule("disable");
        renewal.set_schedule("disable");
        require(renewal.schedule() == disabled, "Fixture timer remained active");
        require(!fs::is_symlink(link), "Timer remained persistently enabled");
    } catch (...) {
        cleanup();
        throw;
    }
    cleanup();
    std::cout << "PASS persistent systemd timer enable, firing, and idempotent disable\n";
}
} // namespace

int main(int argc, char** argv) {
    const bool native = env_is("GITHUB_ACTIONS", "true") && env_is("RUNNER_ENVIRONMENT", "github-hosted");
    if (::geteuid() != 0 || (!native && !debian_guest_fixture::authorized())) {
        std::cerr << "Run the persistent timer fixture on a disposable GitHub-hosted VM\n";
        return 1;
    }
    if (argc != 2) {
        return 2;
    }
    try {
        exercise(argv[1]);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
