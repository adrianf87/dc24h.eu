#include "beta09_systemd_cpp_service.hpp"

#include "api_support.hpp"
#include "beta07_ci_deb.hpp"

#include <pwd.h>
#include <thread>
#include <unistd.h>

namespace beta_test {

void require_sandbox_properties(std::string_view unit, std::string_view runner,
                                const std::function<std::string(std::vector<std::string>)>& invoke) {
    const std::map<std::string, std::string_view> protections{{"User", runner}, {"PrivateNetwork", "yes"},
        {"NoNewPrivileges", "yes"}, {"ProtectSystem", "strict"}, {"ProtectHome", "yes"},
        {"ProtectKernelTunables", "yes"}, {"ProtectControlGroups", "yes"}, {"RestrictAddressFamilies", "AF_UNIX"}};
    require(!runner.empty() && runner != "root" && runner != "0", "Unprivileged systemd service user required");
    for (const auto& [property, value] : protections) {
        require(trim(invoke({"systemctl", "show", "--property=" + property, "--value", std::string(unit)})) == value,
                "Ineffective systemd sandbox property " + property);
    }
}
void rehearse_systemd(const fs::path& installed, const fs::path& config, const fs::path& directory) {
    // This historical maintenance fixture is also executed inside the
    // separately authorized disposable Debian KVM Stage IV guest.
    // Native Ubuntu evidence gates continue to use hosted_image().
    (void)disposable_fixture_image(true);
    require(!tool("sudo").empty() && !tool("systemd-run").empty(), "Hosted systemd fixture tools required");
    const auto binary = fs::canonical(installed);
    const auto ini = fs::canonical(config);
    const auto state = fs::canonical(directory);
    require(binary == fs::path("/") / deb::layout().admin, "Installed CI maintenance authority required");
    require(fs::is_regular_file(ini) && fs::is_directory(state), "Fresh isolated database and private config required");
    const auto unit = "dc24h-beta09-cpp-" + std::to_string(::getpid()) + ".service";
    const auto* user = ::getpwuid(::geteuid());
    require(user && ::geteuid() != 0, "Unprivileged systemd service user required");
    const std::string runner = user->pw_name;
    const auto api = enable_api(ini, state);
    const auto systemctl = [&](const std::string& verb) {
        checked({"sudo", "-n", "systemctl", verb, unit}, 25s);
    };
    const auto active = [&] {
        return command({"systemctl", "is-active", "--quiet", unit}, 25s).status == 0;
    };
    try {
        checked({"sudo", "-n", "systemd-run", "--collect", "--unit=" + unit, "--property=Type=exec",
                 "--property=User=" + runner, "--property=PrivateNetwork=yes", "--property=NoNewPrivileges=yes",
                 "--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=ProtectKernelTunables=yes",
                 "--property=ProtectControlGroups=yes", "--property=CapabilityBoundingSet=",
                 "--property=RestrictAddressFamilies=AF_UNIX", "--property=ReadWritePaths=" + state.string(),
                 binary.string(), "--config", ini.string()}, 25s);
        for (const int cycle : {0, 1}) {
            const auto deadline = std::chrono::steady_clock::now() + 20s;
            for (;;) {
                require(std::chrono::steady_clock::now() < deadline && active(),
                        "Old C++ systemd maintenance service did not reach readiness");
                try {
                    require(fetch_status(api.endpoint, api.token).at("server").at("core_running") == false,
                            "Old C++ maintenance unexpectedly started the hub");
                    break;
                } catch (const std::system_error&) {
                    std::this_thread::sleep_for(100ms);
                }
            }
            require_sandbox_properties(unit, runner, [](auto args) { return checked(std::move(args), 25s); });
            if (cycle == 0) {
                systemctl("restart");
            }
        }
        systemctl("stop");
        require(!active(), "Transient C++ service remained active after stop");
    } catch (...) {
        (void)command({"sudo", "-n", "systemctl", "stop", unit}, 25s);
        (void)command({"sudo", "-n", "systemctl", "reset-failed", unit}, 25s);
        throw;
    }
}

} // namespace beta_test
