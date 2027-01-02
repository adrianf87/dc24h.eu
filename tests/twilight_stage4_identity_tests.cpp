#include "beta_source_checks.hpp"
#include "process_test_command.hpp"

namespace {
using namespace beta_test;

void require_unit(std::string_view text, std::string_view legacy, std::string_view executable) {
    require(text.find("Conflicts=" + std::string(legacy)) != text.npos, "Missing legacy unit conflict");
    contains(text, executable);
    require(text.find("\nAssertPathExists=/etc/dc24h/dc24h-unit-migration-approved\n") != text.npos,
            "Missing operator approval marker");
}
} // namespace

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Expected the project source directory");
        SourceChecks sources(argv[1]);
        const auto cmake = sources.check_group({"CMakeLists.txt", "cmake/LinuxTargets.cmake"},
            {"project(dc24h VERSION 0.9.20"}, {"project(dc24h-twilight"});
        for (const std::string name : {"dc24h", "dc24h-owner", "dc24h-account-admin", "dc24h-service-controller"}) {
            contains(cmake, "add_executable(" + name + " ");
            excludes(cmake, "set_target_properties(" + name + " PROPERTIES OUTPUT_NAME ");
        }
        constexpr auto legacy_hub = "dc24h-twilight.service";
        constexpr auto hub_executable = "ExecStart=/usr/local/bin/dc24h ";
        const auto hub = sources.check("config/dc24h.service.example",
            {"User=dc24h", "Group=dc24h", "WorkingDirectory=/var/lib/dc24h",
             "StateDirectory=dc24h", "ConfigurationDirectory=dc24h"});
        require_unit(hub, legacy_hub, hub_executable);
        auto missing = hub;
        const std::string conflict = "Conflicts=" + std::string(legacy_hub);
        missing.erase(missing.find(conflict), conflict.size());
        rejects([&] { require_unit(missing, legacy_hub, hub_executable); }, "conflict");
        missing = hub;
        missing.insert(missing.find("AssertPathExists="), "# ");
        rejects([&] { require_unit(missing, legacy_hub, hub_executable); }, "approval");

        const auto controller = sources.check("config/dc24h-control.service.example",
            {"User=dc24h-control", "Group=dc24h-admin"});
        require_unit(controller, "dc24h-twilight-control.service", "dc24h-service-controller");
        sources.check("config/dc24h-remote-gateway.service.example",
            {"Conflicts=dc24h-twilight-remote-gateway.service", "User=dc24h-maintenance",
             "Environment=DC24H_REMOTE_RP_ID=localhost", "WorkingDirectory=/opt/dc24h/webadmin"});
        for (const std::string legacy : {"dc24h-twilight", "dc24h-twilight-control", "dc24h-twilight-remote-gateway"}) {
            sources.expect(!fs::exists(sources.root() / "config" / (legacy + ".service.example")),
                           "Legacy template remains for " + legacy);
        }
        for (const auto* file : {"src/service_control/controller.cpp", "config/49-dc24h-control.rules.example",
                                 "webadmin/src/lib/hub-service.ts"}) {
            sources.check(file, {"\"dc24h.service\""}, {"\"dc24h-twilight.service\""});
        }
        sources.check("webadmin/tests/hub-service.test.ts", {R"(unit: "dc24h-twilight.service")",
            "assert.throws(() => parseHubServiceStatus(wrong))"});
        sources.check("src/api/accounts/service.cpp", {"dc24h.service"});
        const auto manifest = Json::parse(sources.check("webadmin/package.json"));
        const auto lock = Json::parse(sources.check("webadmin/package-lock.json"));
        const auto& root_package = lock.at("packages").at("");
        require(manifest.at("name") == "dc24h-webadmin" && lock.at("name") == manifest.at("name") &&
                root_package.at("name") == manifest.at("name"), "Invalid npm package name");
        require(manifest.at("version") == root_package.at("version"), "npm lockfile version mismatch");

        sources.check("tests/beta07_ci_deb.hpp", {R"(legacy_package = "dc24h-high-starter-ci-fixture")",
            R"(package = "dc24h-ci-fixture")", "/__dc24h_ci_fixture_never_start__"});
        sources.check("scripts/beta07_ci_deb.cpp",
            {"legacy ? legacy_package : package", "legacy ? package : legacy_package", "Conflicts: \" + files.opposite",
             "ConditionPathExists=", "unit_guard"}, {"Replaces:"});
        sources.check(".github/workflows/stage4-ubuntu-vm-validation.yml",
            {"--target dc24h ", "stage4_ubuntu_vm_probe_tests", R"(^beta\.04\.stage4\.vm\.probe$)",
             "runs-on: ${{ matrix.os }}", "os: [ubuntu-22.04, ubuntu-24.04, ubuntu-26.04]"}, {"self-hosted"});
        sources.check("src/api/server/status.cpp", {R"(\"name\":\"dc24h.eu\")"});
        sources.check("webadmin/server/remote-webauthn.ts", {"rpName: PRODUCT_NAME, rpID"});
        sources.check("config/apache2-webadmin-https.conf.example", {"ServerName dc24h.eu"});
        sources.check("config/dc24h.sysusers.example", {"u dc24h -"});
        sources.finish();
    });
}
