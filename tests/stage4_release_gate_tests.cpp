#include "beta_source_checks.hpp"
#include "dc24h/version.hpp"

#include <algorithm>

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Pass the dc24h source checkout");
        SourceChecks checks(argv[1]);
        const std::string version(dc24h::version);
        checks.check("CMakeLists.txt", {"set(DC24H_VERSION \"" + version + "\")"});
        checks.check("cmake/ReleaseTests.cmake", {"beta.04.stage4.perf.command", "beta.04.stage4.recovery", "beta.04.stage4.release",
            "add_test(NAME beta.release.gate "});
        checks.check("webadmin/src/lib/status.ts", {"WEBADMIN_VERSION = \"" + version + "\""});
        checks.check("webadmin/tests/fixtures.ts", {"version: \"" + version + "\""});
        checks.check("README.md", {"Current code version: " + version});
        for (const auto* path : {"webadmin/README.md", "doc/README.md", "doc/us/README.md", "doc/pl/README.md"}) {
            checks.check(path, {version});
        }
        const auto upgrade = Json::parse(checks.check(fs::path("config/upgrades") / (version + ".json")));
        const auto& from = member(upgrade, "from");
        checks.expect(member(upgrade, "version") == version && member(upgrade, "hub_migration") == 15 &&
                      member(upgrade, "webadmin_migration") == 11 && from.is_array() &&
                      std::find(from.begin(), from.end(), "0.9.20-rc.2+build.71") != from.end(),
                      "Build 72 upgrade manifest must accept Build 71 and pin both schema levels");
        checks.check(".github/workflows/build.yml", {"feature/stage4-webadmin-dedicated-service", "runs-on: ubuntu-22.04",
            "sanitizer: [address, undefined]", "needs: [application, sanitizers, webadmin-static-preview]"});
        checks.expect(checks.sql_file_count("database/migrations") == 32, "Unexpected native migration catalog size");
        checks.check("webadmin/server/remote-main.ts", {"app.listen(port, \"127.0.0.1\"", "Public remote gateway is disabled"});
        checks.check("config/apache2-webadmin-remote.conf.example", {"Listen 127.0.0.1:8443", "Require local"}, {"0.0.0.0:8443"});
        checks.check("config/apache2-webadmin-https.conf.example", {}, {"/remote/v1/"});
        checks.check("tests/stage4_performance.cpp", {"--ack-isolated", "127.0.0.1", "localhost"});
        checks.check("tests/stage4_private_recovery.cpp", {"--ack-isolated", "--ack-stopped", "O_NOFOLLOW"});
        checks.check("tests/stage4_perf_probe_tests.cpp");
        checks.check("tests/stage4_private_recovery_tests.cpp");
        checks.check("doc/us/BETA_0.4_STAGE_IV.md", {"beta-0.4.13-0.4.16-stage4", "NOT MEASURED", "PENDING", "NO-GO",
            "independent", "Debian 13", "MariaDB", "RPO/RTO", "GitHub Actions"});
        checks.check("doc/pl/BETA_0.4_STAGE_IV.md", {"NOT MEASURED", "PENDING", "NO-GO", "Debian 13", "MariaDB"});
        checks.check("doc/us/BETA_0.4_STAGE_IV_PERFORMANCE.md", {"NOT MEASURED"});
        checks.check("doc/us/BETA_0.4_STAGE_IV_RECOVERY.md", {"NOT MEASURED"});
        checks.finish();
    });
}
