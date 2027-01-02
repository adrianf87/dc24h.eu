#include "beta_source_checks.hpp"

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Expected the project source directory");
        SourceChecks sources(argv[1]);
        sources.check("CMakeLists.txt", {R"(set(DC24H_VERSION "0.9.20-rc.2+build.96"))"});
        sources.check("cmake/ReleaseTests.cmake", {"beta.04.stage1"});
        sources.check("webadmin/src/lib/status.ts", {R"(WEBADMIN_VERSION = "0.9.20-rc.2+build.96")"});
        sources.check(".github/workflows/build.yml",
            {"feature/stage4-webadmin-dedicated-service", "ubuntu-22.04", "ctest --test-dir",
             "npm audit --omit=dev --audit-level=high", "sanitizer: [address, undefined]", "pull_request:"});
        sources.check("webadmin/server/remote-mfa.ts",
            {"replaceTotpSecret", "compactTotpReplay", "renamePrivateLeaf(tmp, enrollmentPath)",
             "syncPrivateParent(enrollmentPath)", "MFA enrollment changed; restart required",
             "visitReplayLedger", "oldCode", "offlineAcknowledged"});
        sources.check("webadmin/server/remote-private-path.ts", {"flags | constants.O_NOFOLLOW", "fsyncSync(dirFd)"});
        sources.check("webadmin/server/remote-mfa-tool.ts",
            {"--offline-ack", "--recovery", "--compact-replay", "replaceTotpSecret",
             "readPrivateJsonRequest(path, 1024)", "Object.keys(row).some(",
             R"(if (!process.argv.includes("--offline-ack")))", "Offline MFA maintenance refused"});
        sources.expect(sources.sql_file_count("database/migrations") == 32, "Expected 32 native migration SQL files");
        sources.check("webadmin/server/remote-audit-store.ts",
            {"openPrivateLeaf", "0o600", "fsyncSync(fd)", "previous", "sequence",
             "sha256", "maxBytes", "dropped", "lstatPrivateLeaf"});
        sources.check("webadmin/server/remote-main.ts",
            {"DC24H_REMOTE_AUDIT_FILE", "openRemoteAuditStore", "strictAudit: true",
             "auditHealthy", "monitor.signal(\"audit_loss\", now)", "setInterval(auditHealthy, 15_000)",
             R"(app.listen(port, "127.0.0.1")"});
        sources.check_group({"webadmin/server/remote-gateway.ts", "webadmin/server/remote-gateway-state.ts",
            "webadmin/server/remote-gateway-login.ts"},
            {R"(new Set(["challenge", "login", "session", "summary", "logout", "passkey/devices", ...passkeyPost]))",
             "const clearAuthority", "options.strictAudit && (!mfaLogged || !loginLogged)"},
            {"child_process"});
        sources.check("config/dc24h-remote-gateway.service.example", {"DC24H_REMOTE_AUDIT_FILE"});
        sources.check("config/apache2-webadmin-remote.conf.example", {}, {"0.0.0.0:8443"});
        for (const auto path : {"doc/us/BETA_0.4_STAGE_I.md", "doc/pl/BETA_0.4_STAGE_I.md"}) {
            sources.check(path, {"beta-0.4.1", "beta-0.4.2", "beta-0.4.3", "beta-0.4.4",
                "WebAuthn", "TOTP", "replay", "0700", "0600", "audit_loss", "8 MiB"});
        }
        sources.finish();
    });
}
