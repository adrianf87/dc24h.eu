#include "script_test_support.hpp"
#include "debian_guest_fixture.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>

#include <fcntl.h>
#include <unistd.h>

namespace {
using namespace script_test;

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

void exercise(const fs::path& source, const char*) {
    const auto tls = module("tls_renewal");
    const auto templates = source / "config/tls-renewal";
    Arguments verify{"/usr/bin/systemd-analyze", "verify"};
    for (const auto& entry : fs::directory_iterator(templates)) {
        if (entry.path().filename().string().starts_with("dc24h-")) {
            verify.push_back(entry.path().string());
        }
    }
    std::sort(verify.begin() + 2, verify.end());
    const auto verified = capture(verify, 15s);
    require(verified.status == 0, verified.err);

    const TestDirectory directory("/run/dc24h-ci-tls");
    const auto name = directory.path.filename().string();
    const auto timer = fs::path("/etc/systemd/system") / (name + ".timer");
    const auto service = fs::path("/etc/systemd/system") / (name + ".service");
    const auto fired = directory.path / "fired";
    const auto template_timer = tls.attr("TIMER").str();
    auto data = read_file(templates / template_timer);
    replace(data, "dc24h-tls-renewal.service", service.filename().string());
    replace(data, "OnCalendar=*-*-* 03,15:00:00 UTC", "OnCalendar=*-*-* *:*:00/3 UTC");
    replace(data, "RandomizedDelaySec=30min", "RandomizedDelaySec=0\nAccuracySec=1s");
    contains(data, "Persistent=true");

    const auto host = call(tls.attr("Host"));
    const auto original_systemctl = host.attr("systemctl");
    const auto timer_name = timer.filename().string();
    host.set_attr("state_dir", path(directory.path));
    host.set_attr("systemctl", callback([&](const Object& args, const Object& kwargs) {
        const auto entries = args.sequence();
        const auto translated = Object::take(PyTuple_New(static_cast<Py_ssize_t>(entries.size())));
        for (std::size_t i = 0; i < entries.size(); ++i) {
            const auto arg = entries[i].str() == template_timer ? Object(timer_name) : entries[i];
            Py_INCREF(arg.get());
            PyTuple_SET_ITEM(translated.get(), static_cast<Py_ssize_t>(i), arg.get());
        }
        return Object::take(PyObject_Call(original_systemctl.get(), translated.get(), kwargs.get()));
    }));
    const auto systemctl = host.attr("systemctl");
    bool installed_service = false;
    bool installed_timer = false;
    const auto cleanup = [&] {
        try {
            if (installed_timer) {
                call(systemctl, {"disable", "--now", template_timer}, {{"timeout", 10}});
                call(systemctl, {"clean", "--what=state", template_timer}, {{"timeout", 10}});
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
        call(systemctl, {"daemon-reload"}, {{"timeout", 10}});
    };
    try {
        write_unit(service, "[Service]\nType=oneshot\nExecStart=/usr/bin/touch " + fired.string() +
            "\nPrivateNetwork=yes\nProtectSystem=strict\nReadWritePaths=" + directory.path.string() + '\n');
        installed_service = true;
        write_unit(timer, data);
        installed_timer = true;
        call(systemctl, {"daemon-reload"}, {{"timeout", 10}});
        const auto renewal = call(tls.attr("Renewal"), {host});
        const auto schedule = renewal.attr("schedule");
        const auto set_schedule = renewal.attr("set_schedule");
        equals(call(schedule), tuple({"disabled", none()}));
        call(set_schedule, {"enable"});
        call(set_schedule, {"enable"});
        const auto link = timer.parent_path() / "timers.target.wants" / timer.filename();
        require(fs::is_symlink(link) && fs::canonical(link) == timer, "Timer was not persistently enabled");

        try {
            wait_for([&] {
                const auto state = call(schedule).sequence();
                if (state.at(0).str() == "active" && PyLong_Check(state.at(1).get()) && fs::exists(fired)) {
                    return true;
                }
                std::this_thread::sleep_for(250ms);
                return false;
            }, 15s, "Timer did not fire and settle");
        } catch (const std::exception&) {
            const auto status = call(host.attr("show"), {template_timer, "LoadState", "ActiveState", "SubState",
                "UnitFileState", "NextElapseUSecRealtime", "LastTriggerUSec"});
            throw std::runtime_error("Timer did not fire and settle: " + status.str());
        }
        call(set_schedule, {"disable"});
        call(set_schedule, {"disable"});
        equals(call(schedule), tuple({"disabled", none()}));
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
    return run_installer_tests(argc, argv, exercise);
}
