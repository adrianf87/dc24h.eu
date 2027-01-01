#include "beta_source_checks.hpp"

namespace {
using namespace beta_test;

void check_apache(SourceChecks& sources) {
    const auto config = sources.check("config/apache2-webadmin-remote.conf.example", {
        "Listen 127.0.0.1:8443", "<VirtualHost 127.0.0.1:8443>", "Require local",
        "SSLEngine On", "SSLStrictSNIVHostCheck On", "SSLProtocol -all +TLSv1.2 +TLSv1.3",
        R"(SSLCipherSuite "ECDHE+AESGCM:ECDHE+CHACHA20:)", "SSLHonorCipherOrder On",
        "SSLCompression Off", "SSLSessionTickets Off",
        "LimitRequestLine 2048", "LimitRequestFields 48", "LimitRequestFieldSize 8192",
        "Timeout 5", "KeepAliveTimeout 2", "MaxKeepAliveRequests 50",
        "ProxyAddHeaders Off", "ProxyPassInherit Off", "MergeSlashes Off", "RewriteEngine On",
        "RewriteCond %{HTTP_HOST} !^localhost:8443$ [NC]", "RewriteCond %{QUERY_STRING} !^$ [OR]",
        R"(RewriteCond %{THE_REQUEST} \s\S*\?)",
        "RewriteCond %{REQUEST_METHOD} !^GET$", "RewriteCond %{REQUEST_METHOD} !^POST$",
        "RewriteCond %{HTTP:Origin} !^https://localhost:8443$",
        "RewriteCond %{REQUEST_URI} ^/remote/v1/passkey/(?:login/(?:options|finish)|enroll/(?:options|finish)|device/(?:rename|revoke))$",
        "RewriteCond %{HTTP:Sec-Fetch-Site} !^(?:same-origin|none)$", "LimitRequestBody 2048",
        "RewriteCond %{HTTP:Content-Length} -gt2048", "RewriteCond %{HTTP:Content-Length} !^[0-9]{1,4}$",
        "RewriteCond %{HTTP:Transfer-Encoding} !^$", "RewriteCond %{HTTP:Content-Length} !^(?:0)?$",
        "RewriteCond %{REQUEST_URI} ^/remote/v1/(?:challenge|session|summary|passkey/devices)$",
        "LimitRequestBody 32768", "RewriteCond %{HTTP:Content-Length} -gt32768",
        "passkey/(?:login/(?:options|finish)|enroll/(?:options|finish)|device/(?:rename|revoke))",
        "%{SSL:SSL_TLS_SNI} !^localhost$", "^(?:index|preview)", "^(?:local|main)-[A-Za-z0-9_-]+",
        R"(ProxyPass "!")", "ProxyPassMatch",
        "challenge|login|session|summary|logout", "Require all denied", "admin-api", "api", "management",
        "frame-ancestors 'none'", R"(Cache-Control "no-store")",
        R"(Cross-Origin-Opener-Policy "same-origin")", R"(Cross-Origin-Resource-Policy "same-origin")",
        R"policy(Permissions-Policy "camera=())policy",
    }, {R"(ProxyPass "/")"});

    for (const auto header : {"Authorization", "Proxy-Authorization", "X-DC24H-Admin-Grant", "X-DC24H-Session",
                              "X-DC24H-Csrf", "Forwarded", "X-Forwarded-For", "X-Forwarded-Port", "X-Forwarded-Prefix",
                              "X-Forwarded-User", "X-Original-URL", "X-Rewrite-URL"}) {
        sources.expect(config.find("RequestHeader unset " + std::string(header)) != config.npos,
                       "Apache did not strip " + std::string(header));
    }
}

void check_systemd(SourceChecks& sources) {
    sources.check("config/dc24h-remote-gateway.service.example", {
        "DC24H_REMOTE_ORIGIN=https://localhost:8443", "DC24H_REMOTE_PORT=4182", "IPAddressDeny=any",
        "StateDirectory=dc24h-remote", "StateDirectoryMode=0700", "StartLimitIntervalSec=60", "StartLimitBurst=5",
        "TimeoutStopSec=20", "KillMode=mixed", "TasksMax=128", "LimitNOFILE=4096", "MemoryMax=512M",
        "DC24H_REMOTE_MFA_FILE=/var/lib/dc24h-remote/mfa.json", "DC24H_REMOTE_MFA_REPLAY_FILE=/var/lib/dc24h-remote/replay.jsonl",
        "IPAddressAllow=localhost", "NoNewPrivileges=true", "ProtectSystem=strict",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "PrivateDevices=true", "ProtectKernelTunables=true",
        "ProtectKernelModules=true", "ProtectKernelLogs=true", "ProtectControlGroups=true", "ProtectClock=true",
        "ProtectHostname=true", "ProtectProc=invisible", "ProcSubset=pid", "RestrictNamespaces=true",
        "RestrictSUIDSGID=true", "RestrictRealtime=true", "LockPersonality=true", "SystemCallArchitectures=native",
        "CapabilityBoundingSet=", "AmbientCapabilities=",
    }, {"DC24H_REMOTE_PUBLIC=", "PrivateNetwork=true", "MemoryDenyWriteExecute=true"});
}

void check_gateway(SourceChecks& sources) {
    sources.check_group({"webadmin/server/remote-gateway.ts", "webadmin/server/remote-gateway-http.ts",
        "webadmin/server/remote-gateway-types.ts", "webadmin/server/remote-gateway-state.ts",
        "webadmin/server/remote-gateway-login.ts", "webadmin/server/remote-gateway-passkeys.ts",
        "webadmin/server/remote-gateway-session.ts"}, {
        "parseRemoteSummary", "/api/v1/admin/access", "/api/v1/management", "/api/v1/status",
        R"("administrator")", R"("owner")", "parseManagement", "sameSecret", "randomBytes",
        "SameSite=Strict", "HttpOnly; Secure", "maxSessions = 4", "absoluteTime = 10 * 60_000", "idleTime = 2 * 60_000",
        "api_unavailable", "session_revoked", "login_refused", "mfaVerify", "mfaVerified", "mfa_ok", "mfa_refused",
        "no-store", "login:global", "authorization", "untrustedProxyHeader",
        R"code(name.startsWith("x-forwarded-"))code", R"(name === "proxy-authorization")",
        "upstreamTimeout = 4000", "signal: AbortSignal.timeout(upstreamTimeout)",
        "readPrivateApiJson(answer, maxUpstreamBody)",
    }, {"parseSnapshot", "/api/v1/management/configuration/write", "/api/v1/management/hub/start",
        "child_process", "exec(", "localStorage", "sessionStorage"});
    sources.check("webadmin/server/remote-main.ts", {
        R"(app.listen(port, "127.0.0.1")", "DC24H_REMOTE_ORIGIN", "DC24H_REMOTE_PUBLIC",
        "credentials(process.env)", "loadTotpVerifier", "mfaVerify: mfa.verify", "DC24H_REMOTE_PASSKEY_FILE",
        "DC24H_REMOTE_RP_ID", "DC24H_REMOTE_RATE_LIMIT_FILE", "openRemoteRateLimitStore",
        "auditStore.verify()", "createRemoteSecurityMonitor",
    });
    sources.check_group({"webadmin/server/remote-mfa.ts", "webadmin/server/remote-mfa-replay.ts"},
                  {"timingSafeEqual", "fsyncSync", "lastUsed", "0o600", "ledgerLimit", "openPrivateLeaf"});
    sources.check("webadmin/server/remote-private-path.ts",
                  {"withPinnedPrivateParent", "constants.O_DIRECTORY | constants.O_NOFOLLOW", "flags | constants.O_NOFOLLOW"});
}

void check_ui_and_release(SourceChecks& sources) {
    sources.check_group({"webadmin/src/remote/RemoteApp.tsx", "webadmin/src/remote/remote-client.ts",
        "webadmin/src/remote/RemoteSignIn.tsx", "webadmin/src/remote/RemoteDevices.tsx",
        "webadmin/src/remote/RemoteMetrics.tsx", "webadmin/src/remote/remote-copy.ts",
        "webadmin/src/remote/useRemoteClockUpdates.ts"},
        {"X-DC24H-Remote-CSRF", R"(call("logout")", R"(call("summary")", "s.mfa === true", R"(name="otp")"},
        {"localStorage", "sessionStorage", "Start/Stop/Restart"});
    sources.check("webadmin/vite.config.ts", {"remote.html"});
    sources.check("CMakeLists.txt", {R"release(set(DC24H_VERSION "0.9.20-rc.2+build.96"))release"});
    sources.check("cmake/ServiceIntegrationTests.cmake", {"apache2.remote.gateway"});
    sources.check("cmake/TestSupport.cmake", {"remote.pilot.preflight"});
    sources.check("cmake/source-policy/CMakeLists.txt", {"remote.gateway.config"});
    sources.check("webadmin/src/lib/status.ts", {R"(WEBADMIN_VERSION = "0.9.20-rc.2+build.96")"});
    sources.check(".github/workflows/build.yml",
        {"feature/stage4-webadmin-dedicated-service", "runs-on: ${{ matrix.os }}"},
        {"runs-on: [self-hosted"});
    sources.expect(sources.sql_file_count("database/migrations") == 32, "Unexpected number of hub migration SQL files");
    sources.expect(fs::is_regular_file(sources.root() / "database/migrations/0012_live_kick_audit.sql"),
                   "Missing live kick audit migration");
}
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        require(argc == 2, "Expected the source tree");
        SourceChecks sources(argv[1]);
        check_apache(sources);
        check_systemd(sources);
        check_gateway(sources);
        check_ui_and_release(sources);
        sources.finish();
    });
}
