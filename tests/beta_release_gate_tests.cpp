#include "beta_source_checks.hpp"

#include <algorithm>

namespace {
using namespace beta_test;

void check_upgrade(SourceChecks& sources, const std::string& version) {
    constexpr auto first_windows = "0.9.20-rc.2+build.92";
    constexpr auto bridge_windows = "0.9.20-rc.2+build.93";
    constexpr auto build_94 = "0.9.20-rc.2+build.94";
    constexpr auto previous = "0.9.20-rc.2+build.95";
    const auto manifest = Json::parse(sources.check("config/upgrades/" + version + ".json"));
    const auto& from = manifest.at("from");
    sources.expect(manifest.at("version") == version && manifest.at("files") == "stage4-install-inventory",
                   "Build 96 upgrade manifest does not match the shipped installer contract");
    sources.expect(from.is_array(), "Build 96 upgrade sources must be an array");
    for (const auto* supported : {"0.9.20-rc.2+build.75", "0.9.20-rc.2+build.86",
                                  "0.9.20-rc.2+build.87", "0.9.20-rc.2+build.88",
                                  "0.9.20-rc.2+build.89", "0.9.20-rc.2+build.90",
                                  "0.9.20-rc.2+build.91", first_windows, bridge_windows, build_94, previous, version.c_str()}) {
        sources.expect(std::find(from.begin(), from.end(), supported) != from.end(),
                       std::string("Build 96 is missing a direct upgrade from ") + supported);
    }
    const auto windows = Json::parse(sources.check("packaging/windows/profile.json"));
    sources.expect(windows.at("schema") == 1 && windows.at("platform") == "windows-x64" &&
                   windows.at("version") == version &&
                   windows.at("from") == Json::array({previous, version}) &&
                   windows.at("hub_migration") == manifest.at("hub_migration") &&
                   windows.at("webadmin_migration") == manifest.at("webadmin_migration"),
                   "Windows must use a separate inventory and matching migration levels");
    sources.check(".github/workflows/windows.yml",
                  {"windows-2022", "windows-2025", "20348", "26100", "contents: read",
                   "persist-credentials: false", "security.unit", "security.negotiation",
                   "panel.spec.ts", "DC24H_ENABLE_DATABASE=OFF", "windows-native.ps1",
                   "path: windows-build95", "--build build-win95"});
    sources.expect(manifest.at("hub_migration") == 15 && sources.sql_file_count("database/migrations") == 32,
                   "Build 96 native migration level differs from its manifest");
    sources.expect(manifest.at("webadmin_migration") == 11 && sources.sql_file_count("database/stage4") == 11,
                   "Build 96 WebAdmin migration level differs from its manifest");
}
} // namespace

int main(int argc, char** argv) {
    using namespace beta_test;
    return test_main([&] {
        require(argc == 2, "Expected the project source directory");
        SourceChecks sources(argv[1]);
        const std::string version = "0.9.20-rc.2+build.96";
        sources.check("CMakeLists.txt", {"set(DC24H_VERSION \"" + version + "\")",
            "add_beta_fixture_test(beta.baseline ", "add_test(NAME beta.release.gate COMMAND beta_release_gate_tests ",
            "add_subdirectory(cmake/source-policy)", "add_test(NAME remote.pilot.preflight "});
        sources.check("cmake/source-policy/CMakeLists.txt",
            {"add_dc24h_source_policy_test(remote_gateway_config_tests remote.gateway.config"});
        sources.check("webadmin/src/lib/status.ts", {"WEBADMIN_VERSION = \"" + version + '"'});
        sources.check("webadmin/tests/fixtures.ts", {"version: \"" + version + '"'});
        sources.check("README.md", {"Current code version: " + version,
            "Release and production activation require Owner approval", "High Starter v0.9.20-rc.1 pre-release"});
        sources.check(".github/workflows/build.yml",
            {"ctest --test-dir", "npm test", "npm run test:e2e", "npm run test:integration",
             "npm run test:static-preview", "DC24H_REQUIRE_APACHE_TESTS=ON",
             "npm audit --omit=dev --audit-level=high", "npm audit --include=dev --include=prod --audit-level=high",
             "sanitizer: [address, undefined]",
             "needs: [application, sanitizers, webadmin-static-preview]", R"(test "$STATIC_PREVIEW_RESULT" = success)"});
        sources.check("webadmin/server/remote-gateway.ts",
            {R"(new Set(["challenge", "login", "session", "summary", "logout", "passkey/devices", ...passkeyPost]))",
             "mfaVerified !== true"},
            {R"("/api/v1/management/configuration/write")", R"("/api/v1/management/hub/start")"});
        sources.check("webadmin/server/remote-main.ts",
            {R"(app.listen(port, "127.0.0.1")", "Public remote gateway is disabled", "mfaVerify: mfa.verify",
             "remoteAuditRecord(event, now)"});
        sources.check("config/apache2-webadmin-remote.conf.example",
            {"Listen 127.0.0.1:8443", "ProxyRequests Off", "Require local"}, {"0.0.0.0:8443"});
        sources.check("config/apache2-webadmin-https.conf.example", {}, {"/remote/v1/", "ProxyPass /remote"});
        sources.check("webadmin/server/remote-mfa.ts", {"openPrivateLeaf", "0o600", "fsyncSync", "lastUsed", "timingSafeEqual"});
        sources.check("webadmin/server/remote-private-path.ts",
            {"flags | constants.O_NOFOLLOW", "constants.O_DIRECTORY | constants.O_NOFOLLOW"});
        sources.check("webadmin/server/remote-audit.ts",
            {R"("login_ok")", R"("login_refused")", R"("mfa_ok")", R"("mfa_refused")", R"("logout")",
             R"("session_revoked")", R"("route_refused")", R"("api_unavailable")", R"(component: "remote-gateway")"},
            {"actor_id:", "password:"});
        sources.check("doc/us/RELEASE_BETA_0.3.md", {"beta-0.3.12", "CI", "MFA", "rollback", "manual"});
        sources.check("doc/pl/RELEASE_BETA_0.3.md", {"beta-0.3.12", "CI", "MFA", "wycofanie", "ręczna"});
        sources.check("src/operations/remote_pilot_main.cpp", {"--ca-file"});
        sources.check("src/operations/installer/install_upgrade.cpp", {"prepare_stage4_release(source, build.path, settings.node)"});
        check_upgrade(sources, version);
        sources.finish();
    });
}
