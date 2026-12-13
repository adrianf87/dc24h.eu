#include "beta09_systemd_cpp_service.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        std::map<std::string, std::string> properties{{"User", "ci-runner"}, {"PrivateNetwork", "yes"},
            {"NoNewPrivileges", "yes"}, {"ProtectSystem", "strict"}, {"ProtectHome", "yes"},
            {"ProtectKernelTunables", "yes"}, {"ProtectControlGroups", "yes"}, {"RestrictAddressFamilies", "AF_UNIX"}};
        const auto verify = [&] {
            require_sandbox_properties("disposable.service", "ci-runner", [&](const auto& args) {
                require(args.size() == 5 && args[0] == "systemctl" && args[1] == "show" &&
                        args[2].starts_with("--property=") && args[3] == "--value" && args[4] == "disposable.service");
                return properties.at(args[2].substr(11)) + '\n';
            });
        };
        verify();
        for (const auto& [name, weakened] : {std::pair{"User", "root"}, std::pair{"PrivateNetwork", "no"},
                 std::pair{"ProtectHome", "no"}, std::pair{"RestrictAddressFamilies", "AF_UNIX AF_INET"}}) {
            const auto saved = properties.at(name);
            properties.at(name) = weakened;
            rejects(verify, "systemd sandbox property");
            properties.at(name) = saved;
        }
    });
}
