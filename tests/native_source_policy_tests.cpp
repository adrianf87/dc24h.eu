// Native equivalents of 20 former Python source-policy test cases.
// These are offline source contract checks, not live network or deployment tests.
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
namespace fs = std::filesystem;
fs::path source_root;
constexpr std::string_view origin = "https://server-747585786.dc24h.eu:7278";

std::string read(std::string_view relative) {
    const auto path = source_root / std::string(relative);
    std::ifstream stream(path, std::ios::binary);
    if (!stream) throw std::runtime_error("Cannot read: " + path.string());
    return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}

void require(bool ok, const std::string& context) {
    if (!ok) throw std::runtime_error(context);
}

void has(std::string_view text, std::string_view needle, std::string_view label) {
    require(text.find(needle) != std::string_view::npos,
            std::string(label) + ": missing " + std::string(needle));
}

void lacks(std::string_view text, std::string_view needle, std::string_view label) {
    require(text.find(needle) == std::string_view::npos,
            std::string(label) + ": forbidden " + std::string(needle));
}

void has_all(std::string_view text, std::initializer_list<std::string_view> terms,
             std::string_view label) {
    for (const auto term : terms) has(text, term, label);
}

void lacks_all(std::string_view text, std::initializer_list<std::string_view> terms,
               std::string_view label) {
    for (const auto term : terms) lacks(text, term, label);
}

void before(std::string_view text, std::string_view first, std::string_view second,
            std::string_view label) {
    const auto a = text.find(first);
    const auto b = text.find(second);
    require(a != std::string_view::npos && b != std::string_view::npos && a < b,
            std::string(label) + ": unexpected security-check order");
}

std::size_t count(std::string_view text, std::string_view term) {
    std::size_t n = 0;
    for (std::size_t pos = 0; (pos = text.find(term, pos)) != std::string_view::npos;
         pos += term.size()) ++n;
    return n;
}

// public_stage4_boundary_tests.py — sixteen one-for-one test cases.
void stage4_dedicated_loopback() {
    const auto main = read("webadmin/server/public-main.ts");
    const auto gateway = read("webadmin/server/public-gateway.ts");
    has_all(main, {R"~(app.listen(4278, "127.0.0.1")~",
                   "OWNER_WEBADMIN_PUBLIC_ACTIVATION_GO"}, "public-main");
    has_all(gateway, {R"~(const internalHost = "127.0.0.1:4278")~",
                      R"~(const prefix = "/stage4/v1/")~"}, "public-gateway");
    lacks(main, "import { remoteGateway }", "public-main");
}

void stage4_apache_public_routes() {
    const auto apache = read("config/apache2-webadmin-public.conf.example");
    has_all(apache, {"Listen 7278", "ServerName server-747585786.dc24h.eu",
        "SSLEngine On", "SSLStrictSNIVHostCheck On",
        "letsencrypt/live/server-747585786.dc24h.eu/fullchain.pem",
        "http://127.0.0.1:4278", "ProxyAddHeaders Off",
        "RequestHeader unset Authorization", "RequestHeader unset X-DC24H-Admin-Grant",
        R"~(DocumentRoot "/usr/local/share/dc24h/stage4")~"}, "public Apache");
    lacks_all(apache, {"51.255.80.233", "ProxyPass /admin-api", "ProxyPass /remote"}, "public Apache");
}

void stage4_public_shell_no_secrets() {
    const auto client = read("webadmin/public-stage4/panel.js");
    const auto html = read("webadmin/public-stage4/index.html");
    has_all(client, {R"~(const api = "/stage4/v1/")~",
                     R"~(call("login/send")~", R"~(call("login/verify")~"}, "public panel");
    has(html, R"~(id="email-code")~", "public HTML");
    lacks(client, "navigator.credentials", "public panel");
    auto combined = client + html;
    std::transform(combined.begin(), combined.end(), combined.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    lacks(combined, "passkey", "public panel");
    lacks_all(client + html, {"/admin-api", "/remote/v1", "DC24H_API_TOKEN_FILE", "localStorage"},
              "public panel");
}

void stage4_distinct_ports() {
    for (const auto locale : {"us", "pl"}) {
        const auto document = read(std::string("doc/") + locale + "/PUBLIC_STAGE_IV_WEBADMIN_DESIGN.md");
        has_all(document, {"adcs://server-747585786.dc24h.eu:1512", origin,
            "62.171.156.32", "`OWNER WEBADMIN PUBLIC ACTIVATION GO`"}, locale);
        lacks(document, "51.255.80.233", locale);
    }
}

void stage4_mailbox_origin() {
    const auto document = read("doc/us/PUBLIC_STAGE_IV_WEBADMIN_DESIGN.md");
    has_all(document, {"Exact browser/API Origin | `https://server-747585786.dc24h.eu:7278`",
        "Fixed sender | `admin@dc24h.eu` via local `msmtp -t`",
        "cookies do **not** isolate by TCP port"}, "Stage IV design");
}

void stage4_mail_sender() {
    const auto mailer = read("webadmin/server/public-msmtp.ts");
    has_all(mailer, {R"~(spawn(binary, ["--file=" + mailConfiguration, "-t"])~",
        "dedicatedMsmtpConfigReady()", "From: admin@dc24h.eu", "To: \" + recipient"},
        "msmtp");
    lacks(mailer, "odbiorca@gmail.com", "msmtp");
    const auto gateway = read("webadmin/server/public-gateway.ts");
    has_all(gateway, {R"~("login/send")~", R"~("login/verify")~"}, "public gateway");
    lacks(gateway, R"~("devices/revoke")~", "public gateway");
}

void stage4_remote_stays_local() {
    const auto main = read("webadmin/server/remote-main.ts");
    const auto apache = read("config/apache2-webadmin-remote.conf.example");
    has_all(main, {R"~(throw new Error("Public remote gateway is disabled"))~",
        R"~(app.listen(port, "127.0.0.1")~"}, "remote-main");
    has_all(apache, {"Listen 127.0.0.1:8443", "<VirtualHost 127.0.0.1:8443>"}, "remote Apache");
    lacks(apache, "Listen 7278", "remote Apache");
}

void stage4_no_automatic_activation() {
    const auto document = read("doc/us/PUBLIC_STAGE_IV_WEBADMIN_DESIGN.md");
    has_all(document, {"reported operation does not imply final security acceptance",
        "`OWNER STAGE IV ACCEPTANCE`", "`OWNER MERGE GO`", "Do not remove those safety checks",
        "GitHub-hosted Ubuntu 22.04, 24.04 and 26.04", "no CI SSH or remote `sudo`"},
        "Stage IV design");
}

void stage4_offline_enrollment() {
    const auto enrollment = read("webadmin/server/public-email-enrollment.ts");
    const auto cli = read("webadmin/server/public-email-enroll-main.ts");
    has_all(enrollment, {"verifyNamedPassword", "reauthorize", "readCode", "sendCode",
        "timingSafeEqual", "publishPrivateLeafNoReplace", "O_EXCL"}, "email enrollment");
    has_all(cli, {"STAGE4_EMAIL_ENROLLMENT_GO", "stdin.setRawMode(true)"}, "email CLI");
    lacks(cli, "console.log", "email CLI");
    lacks(enrollment, "admin@dc24h.eu", "email enrollment");
}

void stage4_cpp_account_api() {
    const auto code = read("src/api/accounts.cpp");
    const auto main = read("src/main.cpp");
    has_all(code, {"public_account_access_handler",
        R"~(request.method == "POST" && request.target == "/api/v1/admin/access")~",
        R"~(request.method == "GET" && request.target == "/api/v1/management")~",
        R"~(return response(404, "{\"error\":\"not_found\"}"))~"}, "native accounts API");
    has_all(main, {"database && stage4_private_auth", "DC24H_STAGE4_PRIVATE_AUTH_ACK"},
            "native hub");
}

void stage4_disabled_unit() {
    const auto unit = read("config/dc24h-stage4-webadmin.service.example");
    has_all(unit, {"User=dc24h-webadmin", "EnvironmentFile=/etc/dc24h/stage4-activation.env",
        "StateDirectoryMode=0700", "NoNewPrivileges=true", "ProtectSystem=strict",
        "DC24H_STAGE4_BRIDGE_SOCKET=", "node24/bin/node"}, "Stage IV unit");
    lacks_all(unit, {"Environment=DC24H_API_TOKEN_FILE",
        "Environment=DC24H_STAGE4_STARTUP_ACK=", "ExecStart=/usr/bin/sudo"}, "Stage IV unit");
}

void stage4_bridge_isolates_token() {
    const auto bridge = read("scripts/stage4_webadmin_bridge.py");
    const auto gateway = read("webadmin/server/public-main.ts");
    const auto adapter = read("webadmin/server/public-bridge-credentials.ts");
    const auto unit = read("config/dc24h-stage4-bridge.service.example");
    has_all(bridge, {"socket.SO_PEERCRED", "ROUTES ="}, "bridge");
    has_all(unit, {"User=dc24h-stage3", "Group=dc24h-webadmin"}, "bridge unit");
    has(gateway, "publicBridgeCredentials(process.env)", "public gateway");
    has(adapter, "env.DC24H_API_TOKEN_FILE", "bridge credentials");
    lacks(gateway, "credentials(process.env)", "public gateway");
}

void stage4_apparmor_enforcement() {
    const auto installer = read("scripts/stage4_install.sh");
    const auto workflow = read(".github/workflows/public-stage4-design.yml");
    has_all(installer, {R"~("${GITHUB_ACTIONS:-}" = "true")~",
        R"~("${RUNNER_ENVIRONMENT:-}" = "github-hosted")~",
        R"~(if ! apparmor_parser -r "$profile"; then)~",
        R"~(elif [ -f "$profile" ])~"}, "Stage IV AppArmor");
    const auto reload = installer.find(R"~(if ! apparmor_parser -r "$profile"; then)~");
    require(reload != std::string::npos && installer.find("exit 1", reload) != std::string::npos,
            "Stage IV AppArmor: missing fail-closed reload");
    before(installer, R"~("${RUNNER_ENVIRONMENT:-}" = "github-hosted")~",
        "install -d -m 0755 /etc/apparmor.d/local", "Stage IV AppArmor");
    has_all(workflow, {R"~("GITHUB_ACTIONS=$GITHUB_ACTIONS")~",
        R"~("RUNNER_ENVIRONMENT=$RUNNER_ENVIRONMENT")~"}, "Stage IV CI");
}

void stage4_mariadb_apparmor_fixture() {
    const auto script = read("scripts/stage4_test_database.sh");
    const auto workflow = read(".github/workflows/public-stage4-design.yml");
    has_all(script, {R"~("${GITHUB_ACTIONS:-}" = "true")~",
        R"~("${RUNNER_ENVIRONMENT:-}" = "github-hosted")~",
        R"~([ "$ID" = ubuntu ] && [ "$VERSION_ID" = 26.04 ])~",
        "scratch=/var/lib/mariadb/stage4-fixture-$fixture_nonce",
        "mysql_exec=(setpriv --reuid=mysql --regid=mysql --init-groups)",
        "mysql_user_arg=()", "socket=/run/mysqld/stage4-fixture-$fixture_nonce.sock",
        "install -d -m 0755 -o mysql -g mysql /run/mysqld",
        R"~("${mysql_exec[@]}" mariadbd)~", "mariadb-install-db --no-defaults",
        R"~(sed -n '1,20p' "$scratch/db-bootstrap.log")~",
        R"~(tail -n 25 "$scratch/db-bootstrap.log")~"}, "Stage IV MariaDB fixture");
    lacks_all(script, {"apparmor_parser", "aa-disable", "aa-complain"}, "Stage IV fixture");
    has(workflow, R"~("GITHUB_ACTIONS=$GITHUB_ACTIONS" "RUNNER_ENVIRONMENT=$RUNNER_ENVIRONMENT")~",
        "Stage IV CI");
    const auto validator = read("webadmin/server/stage4-bootstrap-config.ts");
    has(validator, R"~(requireField("MARIADB_SOCKET", /^\/run\/)~", "MariaDB socket validator");
}

void stage4_browser_install_uses_hosted_libraries() {
    for (const auto name : {"build.yml", "stage4-ubuntu-vm-validation.yml",
                            "public-stage4-design.yml"}) {
        const auto workflow = read(std::string(".github/workflows/") + name);
        has(workflow, "npx playwright install chromium", name);
        lacks(workflow, "playwright install --with-deps", name);
    }
}

void stage4_signed_ubuntu_apt_only() {
    const auto workflow = read(".github/workflows/public-stage3-qualification.yml");
    const auto installer = read(".github/scripts/install-ci-deps.sh");
    require(count(workflow, "bash .github/scripts/install-ci-deps.sh") >= 2,
            "Stage III: packages bypass shared CI installer");
    lacks(workflow, "apt-get ", "Stage III CI");
    has_all(installer, {"Dir::Etc::sourcelist=${ubuntu_apt_source}",
        "Dir::Etc::sourceparts=-", R"~(apt-get "${apt_network_options[@]}" update)~"},
        "signed APT feed");
    lacks(workflow, "--allow-unauthenticated", "Stage III CI");
    lacks(installer, "--allow-unauthenticated", "signed APT feed");
}

// beta_04_stage1_tests.py — four one-for-one test cases.
void beta04_release_hosted_ci() {
    has(read("CMakeLists.txt"), R"~(set(DC24H_VERSION "0.9.20-rc.1+build.5"))~",
        "CMake version");
    has(read("webadmin/src/lib/status.ts"),
        R"~(WEBADMIN_VERSION = "0.9.20-rc.1+build.5")~", "WebAdmin version");
    has_all(read(".github/workflows/build.yml"),
        {"feature/stage4-webadmin-dedicated-service", "ubuntu-22.04",
         "ctest --test-dir", "npm audit --omit=dev --audit-level=high",
         "sanitizer: [address, undefined]", "pull_request:"}, "hosted CI");
    has(read("CMakeLists.txt"), "beta.04.stage1", "CMake test registration");
}

void beta04_mfa_replay_rotation() {
    const auto mfa = read("webadmin/server/remote-mfa.ts");
    has_all(mfa, {"replaceTotpSecret", "compactTotpReplay",
        "renamePrivateLeaf(tmp, enrollmentPath)", "syncPrivateParent(enrollmentPath)",
        "MFA enrollment changed; restart required", "visitReplayLedger", "oldCode",
        "offlineAcknowledged"}, "private MFA rotation");
    has_all(read("webadmin/server/remote-private-path.ts"),
        {"flags | constants.O_NOFOLLOW", "fsyncSync(dirFd)"}, "private path");
    has_all(read("webadmin/server/remote-mfa-tool.ts"),
        {"--offline-ack", "--recovery", "--compact-replay", "replaceTotpSecret",
         "readPrivateJsonRequest(path, 1024)", "Object.keys(row).some(",
         R"~(if (!process.argv.includes("--offline-ack")))~",
         "Offline MFA maintenance refused"}, "offline MFA tool");
    lacks(read("webadmin/server/remote-gateway.ts"), "child_process", "remote gateway");
    std::size_t migrations = 0;
    for (const auto& entry : fs::directory_iterator(source_root / "database/migrations"))
        if (entry.is_regular_file() && entry.path().extension() == ".sql") ++migrations;
    require(migrations == 11, "Main SQL migration catalog must contain 11 migrations");
}

void beta04_private_audit_fail_closed() {
    has_all(read("webadmin/server/remote-audit-store.ts"),
        {"openPrivateLeaf", "0o600", "fsyncSync(fd)", "previous", "sequence",
         "sha256", "maxBytes", "dropped", "lstatPrivateLeaf"}, "private audit");
    has_all(read("webadmin/server/remote-main.ts"),
        {"DC24H_REMOTE_AUDIT_FILE", "openRemoteAuditStore", "strictAudit: true",
         "auditHealthy", "AUDIT_LOSS", R"~(app.listen(port, "127.0.0.1")~"},
        "remote-main");
    has_all(read("webadmin/server/remote-gateway.ts"),
        {R"~(new Set(["challenge", "login", "session", "summary", "logout", "passkey/devices", ...passkeyPost]))~",
         "sessions.clear(); challenges.clear();",
         "options.strictAudit && (!mfaLogged || !loginLogged)"}, "remote gateway");
    has(read("config/dc24h-remote-gateway.service.example"), "DC24H_REMOTE_AUDIT_FILE",
        "remote service");
    lacks(read("config/apache2-webadmin-remote.conf.example"), "0.0.0.0:8443",
        "remote Apache");
}

void beta04_documented_operator_boundaries() {
    for (const auto path : {"doc/us/BETA_0.4_STAGE_I.md", "doc/pl/BETA_0.4_STAGE_I.md"})
        has_all(read(path), {"beta-0.4.1", "beta-0.4.2", "beta-0.4.3", "beta-0.4.4",
            "WebAuthn", "TOTP", "replay", "0700", "0600", "AUDIT_LOSS", "8 MiB"}, path);
}

struct Test {
    std::string_view group;
    std::string_view name;
    void (*run)();
};

constexpr Test tests[] = {
    {"stage4", "dedicated-loopback", stage4_dedicated_loopback},
    {"stage4", "apache-public-routes", stage4_apache_public_routes},
    {"stage4", "public-shell-no-secrets", stage4_public_shell_no_secrets},
    {"stage4", "distinct-ports", stage4_distinct_ports},
    {"stage4", "mailbox-origin", stage4_mailbox_origin},
    {"stage4", "mail-sender", stage4_mail_sender},
    {"stage4", "remote-stays-local", stage4_remote_stays_local},
    {"stage4", "no-automatic-activation", stage4_no_automatic_activation},
    {"stage4", "offline-enrollment", stage4_offline_enrollment},
    {"stage4", "cpp-account-api", stage4_cpp_account_api},
    {"stage4", "disabled-unit", stage4_disabled_unit},
    {"stage4", "bridge-isolates-token", stage4_bridge_isolates_token},
    {"stage4", "apparmor-enforcement", stage4_apparmor_enforcement},
    {"stage4", "mariadb-apparmor-fixture", stage4_mariadb_apparmor_fixture},
    {"stage4", "browser-install", stage4_browser_install_uses_hosted_libraries},
    {"stage4", "signed-ubuntu-apt", stage4_signed_ubuntu_apt_only},
    {"beta04", "release-hosted-ci", beta04_release_hosted_ci},
    {"beta04", "mfa-replay-rotation", beta04_mfa_replay_rotation},
    {"beta04", "private-audit-fail-closed", beta04_private_audit_fail_closed},
    {"beta04", "documented-operator-boundaries", beta04_documented_operator_boundaries},
};
static_assert(std::size(tests) == 20);
} // namespace

int main(int argc, char** argv) {
    if (argc < 2 || argc > 3) {
        std::cerr << "Usage: native_source_policy_tests SOURCE_ROOT [stage4|beta04]\n";
        return 2;
    }
    source_root = fs::path(argv[1]);
    if (!fs::is_directory(source_root)) return 2;
    const std::string_view group = argc == 3 ? argv[2] : "all";
    if (group != "all" && group != "stage4" && group != "beta04") return 2;
    std::size_t passed = 0, failed = 0;
    for (const auto& test : tests) {
        if (group != "all" && test.group != group) continue;
        try {
            test.run();
            std::cout << "PASS " << test.group << '.' << test.name << '\n';
            ++passed;
        } catch (const std::exception& error) {
            std::cerr << "FAIL " << test.group << '.' << test.name << ": " << error.what() << '\n';
            ++failed;
        }
    }
    std::cout << "Native source-policy cases: " << passed << " passed, " << failed << " failed\n";
    return failed ? 1 : 0;
}
