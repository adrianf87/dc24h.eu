// Native equivalents of 60 former Python source-policy test cases.
// These are offline source contract checks, not live network or deployment tests.
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <regex>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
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

std::size_t migration_count() {
    std::size_t migrations = 0;
    for (const auto& entry : fs::directory_iterator(source_root / "database/migrations"))
        if (entry.is_regular_file() && entry.path().extension() == ".sql") ++migrations;
    return migrations;
}

std::string json_string_field(const std::string& json, std::string_view field) {
    const std::regex pattern("\"" + std::string(field) + R"~("\s*:\s*"([^"]+)")~");
    std::smatch match;
    require(std::regex_search(json, match, pattern),
            "Missing JSON string field: " + std::string(field));
    return match[1].str();
}

void service_contract(const std::string& unit, std::string_view legacy,
                      std::string_view executable, bool marker) {
    require(unit.find("Conflicts=" + std::string(legacy)) != std::string::npos,
            "Missing legacy unit conflict");
    has(unit, executable, "new service executable");
    if (marker) {
        require(unit.find("\nAssertPathExists=/etc/dc24h/dc24h-unit-migration-approved\n") !=
                    std::string::npos, "Missing operator approval marker");
    }
}

std::string replaced(std::string text, std::string_view from, std::string_view to) {
    const auto offset = text.find(from);
    require(offset != std::string::npos, "Expected replacement input not found");
    text.replace(offset, from.size(), to);
    return text;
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
    const auto installer = read("scripts/stage4_install.py");
    const auto workflow = read(".github/workflows/public-stage4-design.yml");
    has_all(installer, {R"~(os.environ.get("GITHUB_ACTIONS") == "true")~",
        R"~(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")~",
        R"~(["apparmor_parser", "-r", str(profile)])~",
        R"~(elif profile.is_file() and shutil.which("apparmor_parser"):)~"}, "Stage IV AppArmor");
    const auto reload = installer.find(R"~(["apparmor_parser", "-r", str(profile)])~");
    require(reload != std::string::npos && installer.find("sys.exit(1)", reload) != std::string::npos,
            "Stage IV AppArmor: missing fail-closed reload");
    before(installer, R"~(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")~",
        R"~("/etc/apparmor.d/local")~", "Stage IV AppArmor");
    has_all(workflow, {R"~("GITHUB_ACTIONS=$GITHUB_ACTIONS")~",
        R"~("RUNNER_ENVIRONMENT=$RUNNER_ENVIRONMENT")~"}, "Stage IV CI");
}

void stage4_mariadb_apparmor_fixture() {
    const auto script = read("scripts/stage4_test_database.py");
    const auto workflow = read(".github/workflows/public-stage4-design.yml");
    has_all(script, {R"~(os.environ.get("GITHUB_ACTIONS") == "true")~",
        R"~(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")~",
        R"~(os_release.get("ID") == "ubuntu" and os_release.get("VERSION_ID") == "26.04")~",
        R"~(Path(f"/var/lib/mariadb/stage4-fixture-{fixture_nonce}"))~",
        R"~(["setpriv", "--reuid=mysql", "--regid=mysql", "--init-groups"])~",
        "mysql_user_arg = []",
        R"~(Path(f"/run/mysqld/stage4-fixture-{fixture_nonce}.sock"))~",
        R"~(["install", "-d", "-m", "0755", "-o", "mysql", "-g", "mysql", "/run/mysqld"])~",
        R"~("mariadbd")~", R"~("mariadb-install-db")~",
        "lines[:20]", "lines[-25:]"}, "Stage IV MariaDB fixture");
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

// Former Stage IV identity source-policy suite — seven one-for-one test cases.
void identity_cmake_output_files() {
    const auto cmake = read("CMakeLists.txt");
    for (const auto target : {"dc24h", "dc24h-owner", "dc24h-account-admin",
                              "dc24h-service-controller"}) {
        has(cmake, std::string("add_executable(") + target + " ", "CMake target");
        lacks(cmake, std::string("set_target_properties(") + target + " PROPERTIES OUTPUT_NAME ",
              "CMake output name");
    }
    has(cmake, "project(dc24h VERSION 0.9.20", "CMake project identity");
    lacks(cmake, "project(dc24h-twilight", "CMake project identity");
}

void identity_units_fail_closed() {
    const auto hub = read("config/dc24h.service.example");
    service_contract(hub, "dc24h-twilight.service", "ExecStart=/usr/local/bin/dc24h ", true);
    has_all(hub, {"User=dc24h", "Group=dc24h", "WorkingDirectory=/var/lib/dc24h",
                  "StateDirectory=dc24h", "ConfigurationDirectory=dc24h"}, "hub unit");
    const auto control = read("config/dc24h-control.service.example");
    service_contract(control, "dc24h-twilight-control.service", "dc24h-service-controller", true);
    has_all(control, {"User=dc24h-control", "Group=dc24h-admin"}, "control unit");
    const auto remote = read("config/dc24h-remote-gateway.service.example");
    has_all(remote, {"Conflicts=dc24h-twilight-remote-gateway.service",
                     "User=dc24h-maintenance", "Environment=DC24H_REMOTE_RP_ID=localhost",
                     "WorkingDirectory=/opt/dc24h/webadmin"}, "remote unit");
    for (const auto old : {"dc24h-twilight.service.example", "dc24h-twilight-control.service.example",
                           "dc24h-twilight-remote-gateway.service.example"}) {
        require(!fs::exists(source_root / "config" / old),
                std::string("Obsolete service unit is still present: ") + old);
    }
}

void identity_reject_old_unit() {
    for (const auto path : {"src/service_control/controller.cpp",
                            "config/49-dc24h-control.rules.example",
                            "webadmin/src/lib/hub-service.ts"}) {
        const auto file = read(path);
        has(file, R"~("dc24h.service")~", path);
        lacks(file, R"~("dc24h-twilight.service")~", path);
    }
    has_all(read("webadmin/tests/hub-service.test.ts"),
        {R"~(unit: "dc24h-twilight.service")~",
         "assert.throws(() => parseHubServiceStatus(wrong))"}, "hub-service tests");
    has(read("src/api/accounts.cpp"), "dc24h.service", "accounts API");
}

void identity_npm_manifest_lockfile() {
    const auto manifest = read("webadmin/package.json");
    const auto lock = read("webadmin/package-lock.json");
    const auto root_name = json_string_field(manifest, "name");
    const auto root_version = json_string_field(manifest, "version");
    const auto lock_name = json_string_field(lock, "name");
    const auto packages = lock.find(R"~("packages")~");
    require(packages != std::string::npos, "npm lockfile missing packages");
    const auto empty_package = lock.find(R"~("")~", packages);
    require(empty_package != std::string::npos, "npm lockfile missing root package");
    const auto locked_root = lock.substr(empty_package);
    const auto package_name = json_string_field(locked_root, "name");
    const auto package_version = json_string_field(locked_root, "version");
    require(root_name == "dc24h-webadmin" && lock_name == root_name &&
                package_name == root_name, "npm manifest/lock names differ");
    require(root_version == package_version, "npm manifest/lock versions differ");
}

void identity_ci_package_payloads() {
    const auto fixture = read("scripts/beta07_ci_deb.py");
    has_all(fixture, {R"~(LEGACY_PACKAGE = "dc24h-high-starter-ci-fixture")~",
                      R"~(PACKAGE = "dc24h-ci-fixture")~",
                      "opposite_name = PACKAGE if legacy else LEGACY_PACKAGE",
                      "Conflicts: {opposite_name}", "LEGACY_UNIT",
                      "ConditionPathExists=/__dc24h_ci_fixture_never_start__"}, "CI package");
    lacks(fixture, "Replaces: {opposite_name}", "CI package");
    const auto workflow = read(".github/workflows/stage4-ubuntu-vm-validation.yml");
    has_all(workflow, {"build/Stage4VM/dc24h", "stage4_ubuntu_vm_probe_tests.py",
                       "runs-on: ${{ matrix.os }}",
                       "os: [ubuntu-22.04, ubuntu-24.04, ubuntu-26.04]"}, "VM CI");
    lacks(workflow, "self-hosted", "VM CI");
}

void identity_public_contracts() {
    has(read("src/api/server.cpp"), R"~(\"name\":\"dc24h.eu\")~", "status API");
    has(read("webadmin/server/remote-webauthn.ts"), "rpName: PRODUCT_NAME, rpID", "passkey");
    has(read("config/apache2-webadmin-https.conf.example"), "ServerName dc24h.eu", "Apache DNS");
    has(read("config/dc24h.sysusers.example"), "u dc24h -", "systemd sysusers");
}

void identity_missing_conflict_or_marker_rejected() {
    const auto hub = read("config/dc24h.service.example");
    bool rejected_conflict = false;
    try {
        service_contract(replaced(hub, "Conflicts=dc24h-twilight.service", ""),
                         "dc24h-twilight.service", "ExecStart=/usr/local/bin/dc24h ", true);
    } catch (const std::runtime_error& error) {
        rejected_conflict = std::string_view(error.what()).find("conflict") != std::string_view::npos;
    }
    require(rejected_conflict, "Missing legacy conflict must be rejected");
    bool rejected_marker = false;
    try {
        service_contract(replaced(hub, "\nAssertPathExists=", "\n# AssertPathExists="),
                         "dc24h-twilight.service", "ExecStart=/usr/local/bin/dc24h ", true);
    } catch (const std::runtime_error& error) {
        rejected_marker = std::string_view(error.what()).find("approval") != std::string_view::npos;
    }
    require(rejected_marker, "Missing operator approval marker must be rejected");
}

// remote_gateway_config_tests.py — four one-for-one test cases.
void remote_separate_https_loopback() {
    const auto config = read("config/apache2-webadmin-remote.conf.example");
    has_all(config, {"Listen 127.0.0.1:8443", "<VirtualHost 127.0.0.1:8443>",
        "Require local", "SSLEngine On", "SSLStrictSNIVHostCheck On",
        "SSLProtocol -all +TLSv1.2 +TLSv1.3",
        R"~(SSLCipherSuite "ECDHE+AESGCM:ECDHE+CHACHA20:)~",
        "SSLHonorCipherOrder On", "SSLCompression Off", "SSLSessionTickets Off",
        "LimitRequestLine 2048", "LimitRequestFields 48", "LimitRequestFieldSize 8192",
        "Timeout 5", "KeepAliveTimeout 2", "MaxKeepAliveRequests 50",
        "ProxyAddHeaders Off", "MergeSlashes Off", "RewriteEngine On",
        "RewriteCond %{THE_REQUEST}",
        "RewriteCond %{HTTP_HOST} !^localhost:8443$ [NC]",
        "RewriteCond %{QUERY_STRING} !^$",
        "RewriteCond %{REQUEST_METHOD} !^GET$", "RewriteCond %{REQUEST_METHOD} !^POST$",
        "RewriteCond %{HTTP:Origin} !^https://localhost:8443$",
        "RewriteCond %{REQUEST_URI} ^/remote/v1/passkey/(?:login/(?:options|finish)|enroll/(?:options|finish)|device/(?:rename|revoke))$",
        "RewriteCond %{HTTP:Sec-Fetch-Site} !^(?:same-origin|none)$",
        "LimitRequestBody 2048", "RewriteCond %{HTTP:Content-Length} -gt2048",
        "RewriteCond %{HTTP:Content-Length} !^[0-9]{1,4}$",
        "RewriteCond %{HTTP:Transfer-Encoding} !^$",
        "RewriteCond %{HTTP:Content-Length} !^(?:0)?$",
        "RewriteCond %{REQUEST_URI} ^/remote/v1/(?:challenge|session|summary|passkey/devices)$",
        "LimitRequestBody 32768", "RewriteCond %{HTTP:Content-Length} -gt32768",
        "passkey/(?:login/(?:options|finish)|enroll/(?:options|finish)|device/(?:rename|revoke))",
        R"~(<Files "index.html">)~", "^local-[A-Za-z0-9_-]+", "ProxyPassMatch",
        "challenge|login|session|summary|logout", "Require all denied",
        "admin-api", "api", "management", "frame-ancestors 'none'",
        R"~(Cache-Control "no-store")~",
        R"~(Cross-Origin-Opener-Policy "same-origin")~",
        R"~(Cross-Origin-Resource-Policy "same-origin")~",
        R"~(Permissions-Policy "camera=())~"}, "remote Apache");
    lacks(config, R"~(ProxyPass "/")~", "remote Apache");
    for (const auto header : {"Authorization", "Proxy-Authorization", "X-DC24H-Admin-Grant",
                              "X-DC24H-Session", "X-DC24H-Csrf", "Forwarded", "X-Forwarded-For",
                              "X-Forwarded-Port", "X-Forwarded-Prefix", "X-Forwarded-User",
                              "X-Original-URL", "X-Rewrite-URL"})
        has(config, std::string("RequestHeader unset ") + header, "remote Apache stripped header");
}

void remote_systemd_nonlocal_rejected() {
    const auto unit = read("config/dc24h-remote-gateway.service.example");
    has_all(unit, {"DC24H_REMOTE_ORIGIN=https://localhost:8443", "DC24H_REMOTE_PORT=4182",
        "IPAddressDeny=any", "StateDirectory=dc24h-remote", "StateDirectoryMode=0700",
        "StartLimitIntervalSec=60", "StartLimitBurst=5", "TimeoutStopSec=20",
        "KillMode=mixed", "TasksMax=128", "LimitNOFILE=4096", "MemoryMax=512M",
        "DC24H_REMOTE_MFA_FILE=/var/lib/dc24h-remote/mfa.json",
        "DC24H_REMOTE_MFA_REPLAY_FILE=/var/lib/dc24h-remote/replay.jsonl",
        "IPAddressAllow=localhost", "NoNewPrivileges=true", "ProtectSystem=strict",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "PrivateDevices=true",
        "ProtectKernelTunables=true", "ProtectKernelModules=true", "ProtectKernelLogs=true",
        "ProtectControlGroups=true", "ProtectClock=true", "ProtectHostname=true",
        "ProtectProc=invisible", "ProcSubset=pid", "RestrictNamespaces=true",
        "RestrictSUIDSGID=true", "RestrictRealtime=true", "LockPersonality=true",
        "SystemCallArchitectures=native", "CapabilityBoundingSet=", "AmbientCapabilities="},
        "remote unit sandbox");
    lacks_all(unit, {"DC24H_REMOTE_PUBLIC=", "PrivateNetwork=true",
                     "MemoryDenyWriteExecute=true"}, "remote unit sandbox");
}

void remote_gateway_permissions_and_boundaries() {
    const auto gateway = read("webadmin/server/remote-gateway.ts");
    has(gateway, "parseRemoteSummary", "remote gateway");
    lacks(gateway, "parseSnapshot", "remote gateway");
    has_all(gateway, {"/api/v1/admin/access", "/api/v1/management", "/api/v1/status",
        R"~("administrator")~", R"~("owner")~", "parseManagement", "sameSecret",
        "randomBytes", "SameSite=Strict", "HttpOnly; Secure", "maxSessions = 4",
        "absoluteTime = 10 * 60_000", "idleTime = 2 * 60_000", "api_unavailable",
        "session_revoked", "login_refused", "mfaVerify", "mfaVerified", "mfa_ok",
        "mfa_refused", "no-store", "login:global", "authorization", "untrustedProxyHeader",
        R"~(name.startsWith("x-forwarded-"))~", R"~(name === "proxy-authorization")~",
        "signal: AbortSignal.timeout(4000)",
        R"~(isJsonContentType(answer.headers["content-type"]))~",
        R"~(answer.on("close", scrub))~"}, "remote gateway");
    lacks_all(gateway, {"/api/v1/management/configuration/write", "/api/v1/management/hub/start",
                        "child_process", "exec(", "localStorage", "sessionStorage"}, "remote gateway");
    const auto main = read("webadmin/server/remote-main.ts");
    has_all(main, {R"~(app.listen(port, "127.0.0.1")~", "DC24H_REMOTE_ORIGIN",
        "DC24H_REMOTE_PUBLIC", "credentials(process.env)", "loadTotpVerifier",
        "mfaVerify: mfa.verify", "DC24H_REMOTE_PASSKEY_FILE", "DC24H_REMOTE_RP_ID",
        "DC24H_REMOTE_RATE_LIMIT_FILE", "openRemoteRateLimitStore", "auditStore.verify()",
        "createRemoteSecurityMonitor"}, "remote main");
    has_all(read("webadmin/server/remote-mfa.ts"),
        {"timingSafeEqual", "fsyncSync", "lastUsed", "0o600", "ledgerLimit", "openPrivateLeaf"},
        "remote MFA");
    has_all(read("webadmin/server/remote-private-path.ts"),
        {"withPinnedPrivateParent", "constants.O_DIRECTORY | constants.O_NOFOLLOW",
         "flags | constants.O_NOFOLLOW"}, "remote private path");
}

void remote_no_migration_separate_ui() {
    const auto ui = read("webadmin/src/remote/RemoteApp.tsx");
    has_all(ui, {"X-DC24H-Remote-CSRF", R"~(call("logout")~", R"~(call("summary")~",
        "s.mfa === true", R"~(name="otp")~"}, "remote UI");
    lacks_all(ui, {"localStorage", "sessionStorage", "Start/Stop/Restart"}, "remote UI");
    has(read("webadmin/vite.config.ts"), "remote.html", "remote Vite");
    has(read("CMakeLists.txt"), R"~(set(DC24H_VERSION "0.9.20-rc.1+build.5"))~", "version");
    has(read("webadmin/src/lib/status.ts"),
        R"~(WEBADMIN_VERSION = "0.9.20-rc.1+build.5")~", "version");
    const auto workflow = read(".github/workflows/build.yml");
    has_all(workflow, {"feature/stage4-webadmin-dedicated-service", "runs-on: ${{ matrix.os }}"},
            "hosted CI");
    lacks(workflow, "runs-on: [self-hosted", "hosted CI");
    has_all(read("CMakeLists.txt"), {"remote.gateway.config", "apache2.remote.gateway",
                                   "remote.pilot.preflight"}, "CMake registration");
    require(migration_count() == 11, "Expected 11 SQL migrations");
}

// beta_release_gate_tests.py — four one-for-one test cases.
void beta_release_version_ci_consistent() {
    constexpr auto version = "0.9.20-rc.1+build.5";
    const auto cmake = read("CMakeLists.txt");
    has(cmake, std::string("set(DC24H_VERSION \"") + version + "\")", "version");
    has(read("webadmin/src/lib/status.ts"),
        std::string("WEBADMIN_VERSION = \"") + version + "\"", "version");
    has(read("webadmin/tests/fixtures.ts"), std::string("version: \"") + version + "\"", "version");
    const auto readme = read("README.md");
    has_all(readme, {"Current code version: 0.9.20-rc.1+build.5",
        "Release and production activation require Owner approval",
        "High Starter v0.9.20-rc.1 pre-release"}, "README");
    for (const auto check : {"beta.baseline", "remote.gateway.config", "remote.pilot.preflight",
                             "beta.release.gate"})
        has(cmake, std::string("add_test(NAME ") + check + " ", "CMake release gate");
    has_all(read(".github/workflows/build.yml"),
        {"ctest --test-dir", "npm test", "npm run test:e2e", "npm run test:integration",
         "npm audit --omit=dev --audit-level=high", "sanitizer: [address, undefined]",
         "needs: [application, sanitizers]"}, "CI release gate");
}

void beta_release_fixed_local_routes() {
    const auto gateway = read("webadmin/server/remote-gateway.ts");
    has_all(gateway, {R"~(new Set(["challenge", "login", "session", "summary", "logout", "passkey/devices", ...passkeyPost]))~",
        "mfaVerified !== true"}, "remote gateway");
    lacks_all(gateway, {R"~("/api/v1/management/configuration/write")~",
                        R"~("/api/v1/management/hub/start")~"}, "remote gateway");
    const auto main = read("webadmin/server/remote-main.ts");
    has_all(main, {R"~(app.listen(port, "127.0.0.1")~", "Public remote gateway is disabled",
                   "mfaVerify: mfa.verify"}, "remote main");
    const auto remote = read("config/apache2-webadmin-remote.conf.example");
    has_all(remote, {"Listen 127.0.0.1:8443", "ProxyRequests Off", "Require local"},
            "remote Apache");
    lacks(remote, "0.0.0.0:8443", "remote Apache");
    lacks_all(read("config/apache2-webadmin-https.conf.example"),
              {"/remote/v1/", "ProxyPass /remote"}, "public Apache");
    require(migration_count() == 11, "Expected 11 SQL migrations");
}

void beta_release_mfa_audit_controls() {
    has_all(read("webadmin/server/remote-mfa.ts"),
        {"openPrivateLeaf", "0o600", "fsyncSync", "lastUsed", "timingSafeEqual"}, "remote MFA");
    has_all(read("webadmin/server/remote-private-path.ts"),
        {"flags | constants.O_NOFOLLOW", "constants.O_DIRECTORY | constants.O_NOFOLLOW"},
        "remote private paths");
    const auto audit = read("webadmin/server/remote-audit.ts");
    for (const auto event : {"login_ok", "login_refused", "mfa_ok", "mfa_refused",
                             "logout", "session_revoked", "route_refused", "api_unavailable"})
        has(audit, std::string("\"") + event + "\"", "audit event");
    has(audit, R"~(component: "remote-gateway")~", "audit component");
    lacks_all(audit, {"actor_id:", "password:"}, "audit sensitive fields");
    has(read("webadmin/server/remote-main.ts"), "remoteAuditRecord(event, Date.now())",
        "remote audit");
}

void beta_release_operator_manual_gate() {
    has_all(read("doc/us/RELEASE_BETA_0.3.md"),
        {"beta-0.3.12", "CI", "MFA", "rollback", "manual"}, "US operator guidance");
    has_all(read("doc/pl/RELEASE_BETA_0.3.md"),
        {"beta-0.3.12", "CI", "MFA", "wycofanie", "ręczna"}, "PL operator guidance");
    has(read("scripts/remote_pilot_check.py"), "--ca-file", "remote pilot");
}

// stage4_release_gate_tests.py — five one-for-one test cases.
void stage4_release_versions_agree() {
    constexpr auto version = "0.9.20-rc.1+build.5";
    for (const auto& [path, expected] : std::vector<std::pair<std::string, std::string>>{
        {"CMakeLists.txt", std::string("set(DC24H_VERSION \"") + version + "\")"},
        {"webadmin/src/lib/status.ts", std::string("WEBADMIN_VERSION = \"") + version + "\""},
        {"webadmin/tests/fixtures.ts", std::string("version: \"") + version + "\""},
        {"README.md", std::string("Current code version: ") + version},
        {"webadmin/README.md", version}, {"doc/README.md", version},
        {"doc/us/README.md", version}, {"doc/pl/README.md", version},
    }) has(read(path), expected, path);
}

void stage4_release_required_ci_registered() {
    const auto cmake = read("CMakeLists.txt");
    for (const auto check : {"beta.04.stage4.perf.command", "beta.04.stage4.recovery",
                             "beta.04.stage4.release", "beta.release.gate"})
        has(cmake, std::string("add_test(NAME ") + check + " ", "CMake Stage IV release gate");
    has_all(read(".github/workflows/build.yml"),
        {"feature/stage4-webadmin-dedicated-service", "runs-on: ubuntu-22.04",
         "sanitizer: [address, undefined]", "needs: [application, sanitizers]"}, "CI Stage IV");
}

void stage4_release_private_boundary_schema() {
    require(migration_count() == 11, "Expected 11 SQL migrations");
    has_all(read("webadmin/server/remote-main.ts"),
        {R"~(app.listen(port, "127.0.0.1")~", "Public remote gateway is disabled"},
        "remote main");
    const auto apache = read("config/apache2-webadmin-remote.conf.example");
    has_all(apache, {"Listen 127.0.0.1:8443", "Require local"}, "remote Apache");
    lacks(apache, "0.0.0.0:8443", "remote Apache");
    lacks(read("config/apache2-webadmin-https.conf.example"), "/remote/v1/", "public Apache");
}

void stage4_release_recovery_requires_isolation() {
    const auto perf = read("scripts/stage4_perf_probe.py");
    const auto recovery = read("scripts/stage4_private_recovery_drill.py");
    has(perf, "--ack-isolated", "performance probe");
    has_all(recovery, {"--ack-isolated", "--ack-stopped", "O_NOFOLLOW"}, "recovery drill");
    has_all(perf, {"127.0.0.1", "localhost"}, "performance probe");
    const auto native = read("tests/native_policy_extended_tests.cpp");
    has_all(native, {"perf_greeting_complete_and_strict", "perf_no_implicit_load_or_unverified_tls",
                     "private_reject_nested_backup_restore", "private_untrusted_partial_restore_preserved"},
            "migrated native Stage IV assertions");
    require(fs::is_regular_file(source_root / "tests/native_policy_next_fixtures.py"),
            "Missing offline Stage IV synthetic fixture adapter");
}

void stage4_release_manual_decision() {
    const auto english = read("doc/us/BETA_0.4_STAGE_IV.md");
    const auto polish = read("doc/pl/BETA_0.4_STAGE_IV.md");
    has_all(english, {"beta-0.4.13-0.4.16-stage4", "NOT MEASURED", "PENDING", "NO-GO",
                      "independent", "Debian 13", "MariaDB", "RPO/RTO", "GitHub Actions"},
            "Stage IV US docs");
    has_all(polish, {"NOT MEASURED", "PENDING", "NO-GO", "Debian 13", "MariaDB"},
            "Stage IV PL docs");
    for (const auto path : {"doc/us/BETA_0.4_STAGE_IV_PERFORMANCE.md",
                            "doc/us/BETA_0.4_STAGE_IV_RECOVERY.md"})
        has(read(path), "NOT MEASURED", path);
}

// dc24h_stage3_branding_tests.py — four source-policy cases.
void branding_operator_canonical_name() {
    const auto main = read("src/main.cpp");
    has_all(main, {R"~(std::cout << "dc24h.eu ")~",
                   R"~(std::string("Starting dc24h.eu "))~"}, "hub display");
    for (const auto language : {"us", "pl"})
        has_all(read(std::string("languages/") + language + "/messages.hpp"),
            {"dc24h.eu", "dc24h [--language us|pl] --help | --version"}, "CLI language");
    constexpr auto welcome = "Welcome to dc24h.eu. Guest access is enabled.";
    has(read("include/dc24h/chat/settings.hpp"), welcome, "ADC welcome");
    has(read("config/dc24h.ini.example"),
        std::string("welcome_message = ") + welcome, "INI welcome");
    for (const auto name : {"dc24h", "dc24h-control", "dc24h-remote-gateway"})
        has(read(std::string("config/") + name + ".service.example"),
            "Description=dc24h.eu", "systemd display");
}

void branding_owner_status_identity() {
    const auto api = read("src/api/server.cpp");
    has_all(api, {R"~(\"name\":\"dc24h.eu\")~", R"~(\"product_id\":\"dc24h\")~"}, "status API");
    const auto status = read("webadmin/src/lib/status.ts");
    has(status, "server.product_id === PRODUCT_ID && server.name === PRODUCT_NAME", "WebAdmin status");
    require(count(status, "!hasStatusIdentity(root, server)") == 2,
            "WebAdmin identity guard must check two status surfaces");
    has(read("webadmin/tests/status.test.ts"),
        "assert.throws(() => parseSnapshot(candidate)", "WebAdmin regression");
}

void branding_dns_tls_passkey_identity() {
    for (const auto path : {"config/apache2-webadmin-https.conf.example",
                            "config/apache2-webadmin-https-proxy.conf.example"}) {
        const auto apache = read(path);
        has(apache, "ServerName dc24h.eu", path);
        lacks(apache, "ServerName dc24h.eu-twilight", path);
    }
    has(read("config/apache2-webadmin-https-proxy.conf.example"), "https://dc24h.eu", "Apache proxy");
    const auto passkeys = read("webadmin/server/remote-webauthn.ts");
    has_all(passkeys, {"rpName: PRODUCT_NAME, rpID", "expectedOrigin: origin",
                       "expectedRPID: rpID"}, "passkey identity");
    lacks(passkeys, "expectedRPID: PRODUCT_NAME", "passkey identity");
}

void branding_shared_adc_fixtures() {
    for (const auto path : {"tests/adc_login_process_tests.py", "tests/private_chat_process_tests.py",
                            "tests/native_process_fixtures/message_routing_process_tests_fixture.py", "tests/user_session_process_tests.py",
                            "tests/user_list_process_tests.py"})
        has(read(path), "dc24h.eu.", path);
}

// project_language_policy_tests.py — nine cases. Lock the actual Python policy's
// exact expression and exceptions before exercising its equivalent set logic.
using PathSet = std::set<std::string>;
using LanguageMismatches = std::pair<PathSet, PathSet>;

PathSet reviewed_us_only_documents() {
    const auto policy = read("tests/project_checks.py");
    has(policy, "return sorted((us - pl) - US_ONLY_DOCUMENTS), sorted(pl - us)",
        "Python documentation parity rule");
    const auto start = policy.find("US_ONLY_DOCUMENTS = frozenset({");
    const auto finish = policy.find("})", start);
    require(start != std::string::npos && finish != std::string::npos,
            "Missing reviewed US-only document allowlist");
    const auto literal = policy.substr(start, finish - start);
    const std::regex item(R"~(Path\("([^"]+)"\))~");
    PathSet exceptions;
    for (std::sregex_iterator i(literal.begin(), literal.end(), item), end; i != end; ++i)
        exceptions.insert((*i)[1].str());
    require(exceptions.size() == 4 && count(literal, "Path(") == 4,
            "Python exception allowlist was expanded or malformed");
    return exceptions;
}

LanguageMismatches documentation_mismatches(const PathSet& us, const PathSet& pl) {
    const auto exceptions = reviewed_us_only_documents();
    LanguageMismatches missing;
    for (const auto& name : us)
        if (!pl.contains(name) && !exceptions.contains(name)) missing.first.insert(name);
    for (const auto& name : pl)
        if (!us.contains(name)) missing.second.insert(name);
    return missing;
}

constexpr auto stage_ii = "PUBLIC_STAGE_II_DEBIAN13.md";
constexpr auto stage_iii = "PUBLIC_STAGE_III_ADCS.md";
constexpr auto stage_iii_qualification = "PUBLIC_STAGE_III_QUALIFICATION.md";
constexpr auto stage_iii_premerge = "PUBLIC_STAGE_III_PREMERGE.md";

void language_stage_ii_runbook_us_only() {
    require(documentation_mismatches({"README.md", stage_ii}, {"README.md"}) ==
            LanguageMismatches{}, "Stage II reviewed US-only exception rejected");
}
void language_stage_iii_runbook_us_only() {
    require(documentation_mismatches({"README.md", stage_iii}, {"README.md"}) ==
            LanguageMismatches{}, "Stage III reviewed US-only exception rejected");
}
void language_stage_iii_qualification_us_only() {
    require(documentation_mismatches({"README.md", stage_iii_qualification}, {"README.md"}) ==
            LanguageMismatches{}, "Stage III qualification reviewed exception rejected");
}
void language_stage_iii_premerge_us_only() {
    require(documentation_mismatches({"README.md", stage_iii_premerge}, {"README.md"}) ==
            LanguageMismatches{}, "Stage III premerge reviewed exception rejected");
}
void language_unrelated_us_only_rejected() {
    require(documentation_mismatches({"README.md", "UNREVIEWED_NEW_GUIDE.md"}, {"README.md"}) ==
            LanguageMismatches{{"UNREVIEWED_NEW_GUIDE.md"}, {}},
            "Unreviewed US-only document must be rejected");
}
void language_pl_only_rejected() {
    require(documentation_mismatches({"README.md"}, {"README.md", "UNREVIEWED_PL_GUIDE.md"}) ==
            LanguageMismatches{{}, {"UNREVIEWED_PL_GUIDE.md"}},
            "Unreviewed PL-only document must be rejected");
}
void language_nested_name_not_exempt() {
    for (const auto name : {stage_ii, stage_iii, stage_iii_qualification, stage_iii_premerge}) {
        const std::string nested = std::string("nested/") + name;
        require(documentation_mismatches({nested}, {}) == LanguageMismatches{{nested}, {}},
                "Nested document must not inherit reviewed exception: " + nested);
    }
}
void language_exactly_four_reviewed_exceptions() {
    require(reviewed_us_only_documents() ==
            PathSet{stage_ii, stage_iii, stage_iii_qualification, stage_iii_premerge},
            "US-only documentation exceptions differ from four reviewed runbooks");
}
void language_matching_localized_pairs_pass() {
    const PathSet common{"README.md", stage_ii, stage_iii};
    require(documentation_mismatches(common, common) == LanguageMismatches{},
            "Matching localized documentation pairs should pass");
}

// dc24h_stage5_docs_tests.py — five source/documentation-policy cases.
const std::vector<std::string_view> current_guides{
    "README.md", "config/README.md", "doc/pl/INSTALLATION.md", "doc/us/INSTALLATION.md",
    "doc/pl/CONFIGURATION.md", "doc/us/CONFIGURATION.md", "doc/pl/API.md", "doc/us/API.md",
    "doc/pl/DATABASE_MIGRATIONS.md", "doc/us/DATABASE_MIGRATIONS.md",
    "doc/pl/ACCOUNT_REPOSITORY.md", "doc/us/ACCOUNT_REPOSITORY.md",
    "doc/pl/ADCS_TLS.md", "doc/us/ADCS_TLS.md", "doc/pl/LOGGING.md", "doc/us/LOGGING.md",
    "doc/pl/NETWORK.md", "doc/pl/WEBADMIN.md", "doc/us/WEBADMIN.md",
};
const std::vector<std::string_view> current_headings{
    "doc/README.md", "doc/pl/README.md", "doc/us/README.md", "webadmin/README.md",
};
const std::vector<std::string_view> stage_v_docs{
    "doc/pl/DC24H_STAGE_V.md", "doc/us/DC24H_STAGE_V.md",
};
const std::vector<std::string_view> migration_guides{
    "doc/us/REBRAND_MIGRATION.md", "doc/pl/REBRAND_MIGRATION.md",
};

std::vector<std::string> markdown_links(const std::string& document) {
    const std::regex link(R"~(\]\(([^)]+)\))~");
    std::vector<std::string> links;
    for (std::sregex_iterator i(document.begin(), document.end(), link), end; i != end; ++i)
        links.push_back((*i)[1].str());
    return links;
}

void current_docs_check(std::string_view changed_path = {}, const std::string& changed = {}) {
    const auto document = [&](std::string_view path) {
        return path == changed_path ? changed : read(path);
    };
    const std::regex legacy(R"~((?:\./|\.\./)build/dc24h-twilight\b)~");
    for (const auto path : current_guides)
        require(!std::regex_search(document(path), legacy),
                "Old build artifact in current documentation: " + std::string(path));
    for (const auto path : current_headings) {
        const auto text = document(path);
        require(text.substr(0, text.find('\n')).find("dc24h.eu") != std::string::npos,
                "Canonical name missing in current document index: " + std::string(path));
    }
    for (const auto path : {"doc/us/INSTALLATION.md", "doc/pl/INSTALLATION.md"}) {
        const auto content = document(path);
        has_all(content, {"git clone --branch main https://github.com/adrianf87/dc24h.eu.git",
                          "cd dc24h.eu", "./build/dc24h --"}, path);
        lacks(content,
              "git clone --branch main https://github.com/adrianf87/dc24h.eu-high-starter.git",
              path);
    }
    const auto landing = document("README.md");
    const auto early = landing.substr(0, landing.find("<summary>Beta</summary>"));
    has_all(early, {"High Starter v0.9.20-rc.1 pre-release",
                    "github.com/adrianf87/dc24h.eu/actions/workflows/build.yml",
                    "github.com/adrianf87/dc24h.eu-high-starter/releases/tag/v0.9.20-rc.1"},
            "current README");
    lacks(early, "Stage V source candidate", "current README");
    has(landing, "<summary>Alpha</summary>", "current README");
    const auto changelog = document("CHANGELOG.md");
    const auto stage = changelog.find("## dc24h.eu-twilight rebranding");
    require(stage != std::string::npos, "Missing historic source-rebrand changelog");
    const auto history = changelog.substr(stage + std::string_view("## dc24h.eu-twilight rebranding").size(),
                                          3000);
    has_all(history, {"v0.9.20-rc.1", "No tag"}, "historic changelog");
    for (const auto path : stage_v_docs) {
        const auto content = document(path);
        require(content.size() <= 20000, "Unbounded Stage V documentation");
        has_all(content, {"dc24h.eu-twilight", "dc24h.eu-high-starter", "v0.9.20-rc.1",
                          "Draft PR #9", "rpID", "Origin", "LICENSE", "main"}, path);
        for (const auto& link : markdown_links(content)) {
            if (link.starts_with("http://") || link.starts_with("https://") ||
                link.starts_with('#')) continue;
            const auto target = link.substr(0, link.find('#'));
            require(fs::is_regular_file(source_root / fs::path(path).parent_path() / target),
                    "Broken relative Stage V link: " + std::string(path) + " " + link);
        }
    }
}

void docs_current_provenance() { current_docs_check(); }

void docs_local_links_resolve() {
    PathSet files;
    for (const auto& section : {current_guides, current_headings, stage_v_docs, migration_guides})
        for (const auto file : section) files.insert(std::string(file));
    const std::regex uri(R"~(^[a-zA-Z][a-zA-Z0-9+.-]*:)~");
    std::size_t checked = 0;
    for (const auto& file : files) {
        for (auto link : markdown_links(read(file))) {
            link = link.substr(0, link.find(' '));
            link = link.substr(0, link.find('#'));
            if (link.empty() || link.starts_with("//") || std::regex_search(link, uri)) continue;
            require(fs::is_regular_file(source_root / fs::path(file).parent_path() / link),
                    "Broken local doc link: " + file + " -> " + link);
            ++checked;
        }
    }
    require(checked >= 100, "Insufficient local documentation links checked");
}

void docs_reject_incorrect_clone_or_legacy_binary() {
    for (const auto& [path, old, replacement] :
         std::vector<std::tuple<std::string_view, std::string_view, std::string_view>>{
             {"doc/pl/INSTALLATION.md", "dc24h.eu.git", "dc24h.eu-high-starter.git"},
             {"doc/us/INSTALLATION.md", "./build/dc24h --help", "./build/dc24h-twilight --help"},
             {"README.md", "./build/dc24h --version", "./build/dc24h-twilight --version"},
             {"README.md", "High Starter v0.9.20-rc.1 pre-release", "Stage V source candidate"},
         }) {
        const auto altered = replaced(read(path), old, replacement);
        bool rejected = false;
        try { current_docs_check(path, altered); }
        catch (const std::runtime_error&) { rejected = true; }
        require(rejected, "Unsafe documentation mutation was accepted: " + std::string(path));
    }
}

void docs_historical_licensing_and_hosts() {
    const auto landing = read("README.md");
    has_all(landing, {"github.com/adrianf87/dc24h.eu-high-starter/issues/242",
                      "github.com/adrianf87/dc24h.eu-high-starter/pull/243"}, "source history");
    has(read("LICENSE").substr(0, 150), "GNU GENERAL PUBLIC LICENSE", "license");
    for (const auto path : stage_v_docs)
        has_all(read(path), {"/etc/dc24h", "/var/lib/dc24h"}, path);
}

void docs_stage_v_github_provenance() {
    for (const auto path : stage_v_docs) {
        const auto content = read(path);
        has_all(content, {"dc24h.eu-twilight — independent C++20 ADC/ADCS hub",
            "ChatGPT Codex Connector", "Cursor", "All repositories", "direct-connect",
            "cpp20", "webadmin", "12"}, path);
        lacks_all(content, {"Coded by ChatGPT (High reasoning level)", "remain unverified"}, path);
    }
}

// Two additional static checks previously embedded in live process/security suites.
void recovery_audit_events_match_gateway() {
    const auto script = read("scripts/stage4_private_recovery_drill.py");
    const auto gateway = read("webadmin/server/remote-audit.ts");
    const auto script_begin = script.find("AUDIT_EVENTS = {");
    const auto script_end = script.find('}', script_begin);
    const auto ts_begin = gateway.find("export const remoteAuditEvents = [");
    const auto ts_end = gateway.find("] as const", ts_begin);
    require(script_begin != std::string::npos && script_end != std::string::npos &&
            ts_begin != std::string::npos && ts_end != std::string::npos,
            "Missing runtime audit-event contracts");
    const std::regex quoted(R"~("([a-z_]+)")~");
    const auto events = [&](const std::string& text) {
        PathSet entries;
        for (std::sregex_iterator i(text.begin(), text.end(), quoted), end; i != end; ++i)
            entries.insert((*i)[1].str());
        return entries;
    };
    require(events(script.substr(script_begin, script_end - script_begin)) ==
            events(gateway.substr(ts_begin, ts_end - ts_begin)),
            "Private recovery event list differs from remote gateway audit contract");
}

void codeql_generated_ts_not_source_scanned() {
    const auto workflow = read(".github/workflows/beta07-codeql.yml");
    has(workflow, R"~(cmake -S . -B "$RUNNER_TEMP/beta07-codeql-build")~", "CodeQL CI");
    lacks(workflow, "-B build/CodeQL", "CodeQL CI");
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
    {"identity", "cmake-output-files", identity_cmake_output_files},
    {"identity", "units-fail-closed", identity_units_fail_closed},
    {"identity", "reject-old-unit", identity_reject_old_unit},
    {"identity", "npm-manifest-lockfile", identity_npm_manifest_lockfile},
    {"identity", "ci-package-payloads", identity_ci_package_payloads},
    {"identity", "public-contracts", identity_public_contracts},
    {"identity", "missing-conflict-or-marker-rejected", identity_missing_conflict_or_marker_rejected},
    {"remote", "separate-https-loopback", remote_separate_https_loopback},
    {"remote", "systemd-nonlocal-rejected", remote_systemd_nonlocal_rejected},
    {"remote", "gateway-permissions-boundaries", remote_gateway_permissions_and_boundaries},
    {"remote", "no-migration-separate-ui", remote_no_migration_separate_ui},
    {"beta-release", "version-ci-consistent", beta_release_version_ci_consistent},
    {"beta-release", "fixed-local-routes", beta_release_fixed_local_routes},
    {"beta-release", "mfa-audit-controls", beta_release_mfa_audit_controls},
    {"beta-release", "operator-manual-gate", beta_release_operator_manual_gate},
    {"stage4-release", "versions-agree", stage4_release_versions_agree},
    {"stage4-release", "required-ci-registered", stage4_release_required_ci_registered},
    {"stage4-release", "private-boundary-schema", stage4_release_private_boundary_schema},
    {"stage4-release", "recovery-requires-isolation", stage4_release_recovery_requires_isolation},
    {"stage4-release", "manual-decision", stage4_release_manual_decision},
    {"branding", "operator-canonical-name", branding_operator_canonical_name},
    {"branding", "owner-status-identity", branding_owner_status_identity},
    {"branding", "dns-tls-passkey-identity", branding_dns_tls_passkey_identity},
    {"branding", "shared-adc-fixtures", branding_shared_adc_fixtures},
    {"language", "stage-ii-runbook-us-only", language_stage_ii_runbook_us_only},
    {"language", "stage-iii-runbook-us-only", language_stage_iii_runbook_us_only},
    {"language", "stage-iii-qualification-us-only", language_stage_iii_qualification_us_only},
    {"language", "stage-iii-premerge-us-only", language_stage_iii_premerge_us_only},
    {"language", "unrelated-us-only-rejected", language_unrelated_us_only_rejected},
    {"language", "pl-only-rejected", language_pl_only_rejected},
    {"language", "nested-name-not-exempt", language_nested_name_not_exempt},
    {"language", "exactly-four-reviewed-exceptions", language_exactly_four_reviewed_exceptions},
    {"language", "matching-localized-pairs", language_matching_localized_pairs_pass},
    {"docs", "current-provenance", docs_current_provenance},
    {"docs", "local-links-resolve", docs_local_links_resolve},
    {"docs", "reject-clone-legacy-binary", docs_reject_incorrect_clone_or_legacy_binary},
    {"docs", "historical-licensing-hosts", docs_historical_licensing_and_hosts},
    {"docs", "stage-v-github-provenance", docs_stage_v_github_provenance},
    {"audit-contract", "events-match-gateway", recovery_audit_events_match_gateway},
    {"codeql-ci", "generated-ts-not-source-scanned", codeql_generated_ts_not_source_scanned},
};
static_assert(std::size(tests) == 60);
} // namespace

int main(int argc, char** argv) {
    if (argc < 2 || argc > 3) {
        std::cerr << "Usage: native_source_policy_tests SOURCE_ROOT "
                     "[stage4|beta04|identity|remote|beta-release|stage4-release|"
                     "branding|language|docs|audit-contract|codeql-ci]\n";
        return 2;
    }
    source_root = fs::path(argv[1]);
    if (!fs::is_directory(source_root)) return 2;
    const std::string_view group = argc == 3 ? argv[2] : "all";
    if (group != "all" && group != "stage4" && group != "beta04" &&
        group != "identity" && group != "remote" && group != "beta-release" &&
        group != "stage4-release" && group != "branding" && group != "language" &&
        group != "docs" && group != "audit-contract" && group != "codeql-ci") return 2;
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
