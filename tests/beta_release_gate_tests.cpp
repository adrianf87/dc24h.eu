#include "beta_source_checks.hpp"
#include "dc24h/version.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>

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
                   windows.at("builds") == Json::array({"17763", "20348", "26100"}) &&
                   windows.at("version") == version &&
                   windows.at("from") == Json::array({previous, version}) &&
                   windows.at("hub_migration") == manifest.at("hub_migration") &&
                   windows.at("webadmin_migration") == manifest.at("webadmin_migration"),
                   "Windows must use a separate inventory and matching migration levels");
    sources.check(".github/workflows/windows.yml",
                  {"windows-2022", "windows-2025", "20348", "26100", "contents: read",
                   "persist-credentials: false", "windows-ctest-report.ps1 -Path build-msvc/msvc.xml -Suite Portable",
                   "windows-ctest-report.ps1 -Path build-win/native.xml -Suite Native",
                   "panel.spec.ts", "DC24H_ENABLE_DATABASE=OFF", "windows-native.ps1",
                   "path: windows-build95", "--build build-win95"});
    sources.check(".github/workflows/windows-2019-qualification.yml",
                  {"windows-2019-full-qualification-", "Verify complete exact-head evidence"});
    sources.check(".github/scripts/windows-vm-guest.ps1",
                  {"-Path $msvcReport -Suite Portable", "-Path $nativeReport -Suite Native",
                   "DC24H_ENABLE_DATABASE=OFF", "windows-native.ps1"});
    sources.check(".github/scripts/windows-ctest-report.ps1",
                  {"security.unit", "security.negotiation", "adc.identity", "adc.authentication",
                   "adc.login", "logging.windows", "maxmind.platform"});
    sources.check(".github/scripts/windows-native.ps1", {"windows-native-stage4.ps1"});
    sources.check(".github/scripts/windows-native-stage4.ps1", {"node --import tsx --test tests/remote-windows-http.test.ts"});
    sources.expect(manifest.at("hub_migration") == 15 && sources.sql_file_count("database/migrations") == 32,
                   "Build 96 native migration level differs from its manifest");
    sources.expect(manifest.at("webadmin_migration") == 11 && sources.sql_file_count("database/stage4") == 11,
                   "Build 96 WebAdmin migration level differs from its manifest");
}

std::vector<std::string> apache_directives(const std::string& config,
                                           std::initializer_list<std::string_view> names) {
    std::istringstream lines(config);
    std::vector<std::string> directives;
    for (std::string line; std::getline(lines, line);) {
        line = trim(line);
        const std::string_view text(line);
        const auto name = text.substr(0, text.find_first_of(" \t"));
        const auto selected = std::ranges::find_if(names, [name](std::string_view candidate) {
            return std::ranges::equal(name, candidate, [](unsigned char left, unsigned char right) {
                return std::tolower(left) == std::tolower(right);
            });
        });
        if (selected == names.end()) {
            continue;
        }
        directives.emplace_back(*selected);
        const auto arguments = trim(text.substr(name.size()));
        if (!arguments.empty()) {
            directives.back() += ' ';
            directives.back() += arguments;
        }
    }
    return directives;
}

void check_apache_scope(SourceChecks& sources) {
    const std::initializer_list<std::string_view> proxy{
        "ProxyPass", "ProxyPassInherit", "ProxyPassMatch", "ProxyPassReverse", "ProxyRequests",
    };
    const auto remote = sources.check("config/apache2-webadmin-remote.conf.example", {"Require local"});
    const std::vector<std::string> remote_listeners{"Listen 127.0.0.1:8443", "<VirtualHost 127.0.0.1:8443>"};
    sources.expect(apache_directives(remote, {"Listen", "<VirtualHost"}) == remote_listeners,
                   "Remote Apache must listen only on 127.0.0.1:8443");
    const std::vector<std::string> remote_proxy{
        "<VirtualHost 127.0.0.1:8443>",
        "ProxyPassInherit Off",
        "ProxyRequests Off",
        "ProxyPreserveHost Off",
        "ProxyAddHeaders Off",
        "TraceEnable Off",
        R"(ProxyPass "!")",
        R"(ProxyPassMatch "http://127.0.0.1:4182$1")",
        R"(ProxyPassReverse "/remote/v1/" "http://127.0.0.1:4182/remote/v1/")",
        "</VirtualHost>",
    };
    sources.expect(apache_directives(remote, {"<VirtualHost", "</VirtualHost>", "ProxyPass", "ProxyPassInherit",
                                             "ProxyPassMatch", "ProxyPassReverse", "ProxyRequests",
                                             "ProxyPreserveHost", "ProxyAddHeaders", "TraceEnable"}) == remote_proxy,
                   "Remote Apache must scope its proxy settings and approved routes to the loopback vhost");
    const auto locations = apache_directives(remote, {"<Location", "</Location>", "<LocationMatch", "</LocationMatch>",
                                                      "ProxyPass", "ProxyPassMatch"});
    const std::vector<std::string> fallback{R"(<Location "/">)", R"(ProxyPass "!")", "</Location>"};
    const std::vector<std::string> routes{
        R"scope(<LocationMatch "^(/remote/v1/(?:challenge|login|session|summary|logout|passkey/devices|passkey/(?:login/(?:options|finish)|enroll/(?:options|finish)|device/(?:rename|revoke))))$">)scope",
        R"(ProxyPassMatch "http://127.0.0.1:4182$1")",
        "</LocationMatch>",
    };
    sources.expect(!std::ranges::search(locations, fallback).empty() && !std::ranges::search(locations, routes).empty(),
                   "Remote Apache must keep the fallback exclusion and exact route mapping in their own locations");

    const auto preview = sources.check("config/apache2-webadmin-https.conf.example", {}, {"/remote/v1/", "127.0.0.1:4182"});
    sources.expect(apache_directives(preview, proxy) == std::vector<std::string>{"ProxyRequests Off", "ProxyPassInherit Off"},
                   "The static HTTPS preview must not proxy requests");
    const auto public_site = sources.check("config/apache2-webadmin-public.conf.example", {}, {"/remote/v1/", "127.0.0.1:4182"});
    const auto public_proxy = apache_directives(public_site, proxy);
    sources.expect(public_proxy.size() == 3 && public_proxy[0] == "ProxyRequests Off" &&
                   public_proxy[1] == R"(ProxyPassMatch "^(/stage4/v1/maxminddb)$" "http://127.0.0.1:4278$1")" &&
                   public_proxy[2].starts_with(R"(ProxyPassMatch "^(/stage4/v1/(?:)") &&
                   public_proxy[2].ends_with(R"(|maxminddb/automatic))$" "http://127.0.0.1:4278$1")"),
                   "The public Stage IV vhost must forward only its own namespace to its dedicated backend");
    const std::vector<std::string> maxmind_workers{
        R"(<Proxy "http://127.0.0.1:4278/stage4/v1/maxminddb/automatic">)", "ProxySet timeout=25", "</Proxy>",
        R"(<Proxy "http://127.0.0.1:4278/stage4/v1/maxminddb">)", "ProxySet timeout=185", "</Proxy>",
    };
    sources.expect(apache_directives(public_site, {"<Proxy", "ProxySet", "</Proxy>"}) == maxmind_workers,
                   "The MaxMindDB upload timeout must apply to its own Apache worker");
}
} // namespace

int main(int argc, char** argv) {
    using namespace beta_test;
    return test_main([&] {
        require(argc == 2, "Expected the project source directory");
        SourceChecks sources(argv[1]);
        const std::string version = "0.9.20-rc.2+build.96";
        const std::string release_name = "RC.2 Build 96";
        sources.expect(dc24h::version == version && dc24h::release_name == release_name,
                       "The compiled native build identity differs from the release under review");
        sources.check("CMakeLists.txt", {"set(DC24H_VERSION \"" + version + "\")",
            "include(cmake/TestSupport.cmake)", "include(cmake/ReleaseTests.cmake)"});
        sources.check("cmake/ReleaseTests.cmake", {"add_beta_fixture_test(beta.baseline ",
            "add_test(NAME beta.release.gate COMMAND beta_release_gate_tests "});
        sources.check("cmake/TestSupport.cmake", {"add_subdirectory(cmake/source-policy)",
            "add_test(NAME remote.pilot.preflight "});
        sources.check("cmake/source-policy/CMakeLists.txt",
            {"add_dc24h_source_policy_test(remote_gateway_config_tests remote.gateway.config"});
        sources.check("webadmin/src/lib/status.ts", {"WEBADMIN_VERSION = \"" + version + '"',
                                                    "WEBADMIN_RELEASE_NAME = \"" + release_name + '"'});
        sources.check("webadmin/tests/fixtures.ts", {"version: \"" + version + '"'});
        sources.check("README.md", {"Current code version: " + version,
            "Release and production activation require Owner approval", "High Starter v0.9.20-rc.1 pre-release"});
        sources.check(".github/workflows/build.yml",
            {"ctest --test-dir", "npm test", "npm run test:e2e", "npm run test:integration",
             "npm run test:static-preview", "DC24H_REQUIRE_APACHE_TESTS=ON",
             "npm audit --omit=dev --audit-level=high", "npm audit --include=dev --include=prod --audit-level=high",
             "sanitizer: [address, undefined]",
             "needs: [application, sanitizers, webadmin-static-preview]", R"(test "$STATIC_PREVIEW_RESULT" = success)"});
        sources.check_group({"webadmin/server/remote-gateway.ts", "webadmin/server/remote-gateway-types.ts",
            "webadmin/server/remote-gateway-http.ts", "webadmin/server/remote-gateway-state.ts",
            "webadmin/server/remote-gateway-login.ts", "webadmin/server/remote-gateway-passkeys.ts",
            "webadmin/server/remote-gateway-session.ts"},
            {R"(new Set(["challenge", "login", "session", "summary", "logout", "passkey/devices", ...passkeyPost]))",
             "mfaVerified !== true"},
            {R"("/api/v1/management/configuration/write")", R"("/api/v1/management/hub/start")"});
        sources.check("webadmin/server/remote-main.ts",
            {R"(app.listen(port, "127.0.0.1")", "Public remote gateway is disabled", "mfaVerify: mfa.verify",
             "remoteAuditRecord(event, now)"});
        sources.check("webadmin/server/windows-remote.ts",
            {R"(app.listen({ host: "127.0.0.1", port: 8443, exclusive: true)", "OWNER_REMOTE_WEBADMIN_ACTIVATION_GO"});
        sources.check_group({"webadmin/server/remote-mfa.ts", "webadmin/server/remote-mfa-replay.ts"},
            {"openPrivateLeaf", "0o600", "fsyncSync", "lastUsed", "timingSafeEqual"});
        sources.check("webadmin/server/remote-private-path.ts",
            {"flags | constants.O_NOFOLLOW", "constants.O_DIRECTORY | constants.O_NOFOLLOW"});
        sources.check("webadmin/server/remote-audit.ts",
            {R"("login_ok")", R"("login_refused")", R"("mfa_ok")", R"("mfa_refused")", R"("logout")",
             R"("session_revoked")", R"("route_refused")", R"("api_unavailable")", R"(component: "remote-gateway")"},
            {"actor_id:", "password:"});
        sources.check("doc/us/RELEASE_BETA_0.3.md", {"beta-0.3.12", "CI", "MFA", "rollback", "manual"});
        sources.check("doc/pl/RELEASE_BETA_0.3.md", {"beta-0.3.12", "CI", "MFA", "wycofanie", "ręczna"});
        for (const auto* guide : {"doc/us/REMOTE_GATEWAY.md", "doc/pl/REMOTE_GATEWAY.md"}) {
            sources.check(guide, {release_name, version, "ChaCha20-Poly1305"});
        }
        sources.check("doc/us/SERVER_UPGRADE.md", {"Build 96 manual approval and rollback",
            "GO/NO-GO", "TOTP replay history", "passkey revocations", "private audit chain"});
        sources.check("doc/pl/SERVER_UPGRADE.md", {"Build 96 i ręczna zgoda na uruchomienie oraz wycofanie",
            "GO/NO-GO", "zużytych kroków TOTP", "unieważnienia", "łańcuch prywatnego audytu"});
        sources.check("src/operations/remote_pilot_main.cpp", {"--ca-file"});
        sources.check("src/operations/installer/install_upgrade.cpp", {"prepare_stage4_release(source, build.path, settings.node)"});
        check_upgrade(sources, version);
        check_apache_scope(sources);
        sources.finish();
    });
}
