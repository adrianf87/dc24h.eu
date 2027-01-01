#include "beta_source_checks.hpp"
#include "process_test_command.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <regex>

namespace {
using namespace beta_test;
using process_test::CapturedCommand;

constexpr auto fqdn = "server-747585786.dc24h.eu";
const std::string origin = std::string("https://") + fqdn + ":7278";
constexpr auto stage4_workflow = ".github/workflows/public-stage4-design.yml";

void public_gateway(SourceChecks& sources) {
    sources.check("webadmin/server/public-main.ts",
                  {R"(app.listen(4278, "127.0.0.1")", "OWNER_WEBADMIN_PUBLIC_ACTIVATION_GO"},
                  {"import { remoteGateway }"});
    sources.check("webadmin/server/public-gateway.ts",
                  {R"(const internalHost = "127.0.0.1:4278")", R"(const prefix = "/stage4/v1/")",
                   R"("login/send")", R"("login/verify")"}, {R"("devices/revoke")"});
    sources.check("config/apache2-webadmin-public.conf.example",
        {"Listen 7278", "ServerName server-747585786.dc24h.eu", "SSLEngine On", "SSLStrictSNIVHostCheck On",
         "letsencrypt/live/server-747585786.dc24h.eu/fullchain.pem", "http://127.0.0.1:4278", "ProxyAddHeaders Off",
         "RequestHeader unset Authorization", "RequestHeader unset X-DC24H-Admin-Grant",
         R"(DocumentRoot "/usr/local/share/dc24h/stage4")"},
        {"51.255.80.233", "ProxyPass /admin-api", "ProxyPass /remote"});

    const auto client = sources.check("webadmin/public-stage4/panel.js",
        {R"(const api = "/stage4/v1/")", R"(call("login/send")", R"(call("login/verify")"}, {"navigator.credentials"});
    const auto html = sources.check("webadmin/public-stage4/index.html", {R"(id="email-code")"});
    auto page = client + html;
    for (const auto forbidden : {"/admin-api", "/remote/v1", "DC24H_API_TOKEN_FILE", "localStorage"}) {
        sources.expect(page.find(forbidden) == page.npos, std::string("Public shell contains ") + forbidden);
    }
    std::ranges::transform(page, page.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    sources.expect(page.find("passkey") == page.npos, "Public shell contains passkey support");

    sources.check("webadmin/server/public-msmtp.ts",
        {R"(spawn(binary, ["--file=" + mailConfiguration, "-t"])", "dedicatedMsmtpConfigReady()",
         R"(sender = "admin@dc24h.eu")", "!isSafeMailbox(sender)", R"(To: " + recipient)"},
        {"odbiorca@gmail.com"});
    sources.check("webadmin/server/remote-main.ts",
        {R"code(throw new Error("Public remote gateway is disabled"))code", R"(app.listen(port, "127.0.0.1")"});
    sources.check("config/apache2-webadmin-remote.conf.example",
        {"Listen 127.0.0.1:8443", "<VirtualHost 127.0.0.1:8443>"}, {"Listen 7278"});
}

void owner_design(SourceChecks& sources) {
    for (const auto locale : {"us", "pl"}) {
        sources.check(fs::path("doc") / locale / "PUBLIC_STAGE_IV_WEBADMIN_DESIGN.md",
            {std::string("adcs://") + fqdn + ":1512", origin, "62.171.156.32", "`OWNER WEBADMIN PUBLIC ACTIVATION GO`"},
            {"51.255.80.233"});
    }
    sources.check("doc/us/PUBLIC_STAGE_IV_WEBADMIN_DESIGN.md", {
        "Exact browser/API Origin | `" + origin + "`", "Fixed sender | `admin@dc24h.eu` via local `msmtp -t`",
        "cookies do **not** isolate by TCP port", "reported operation does not imply final security acceptance",
        "`OWNER STAGE IV ACCEPTANCE`", "`OWNER MERGE GO`", "Do not remove those safety checks",
        "GitHub-hosted Ubuntu 22.04, 24.04 and 26.04", "no CI SSH or remote `sudo`",
    });
}

void private_authentication(SourceChecks& sources) {
    sources.check("webadmin/server/public-email-enrollment.ts",
        {"verifyNamedPassword", "reauthorize", "readCode", "sendCode", "timingSafeEqual", "publishPrivateLeafNoReplace", "O_EXCL"},
        {"admin@dc24h.eu"});
    sources.check("webadmin/server/public-email-enroll-main.ts", {"STAGE4_EMAIL_ENROLLMENT_GO", "stdin.setRawMode(true)"},
                  {"console.log"});
    sources.check("src/api/accounts/private_access.cpp",
        {"public_account_access_handler", R"(request.method == "POST" && request.target == "/api/v1/admin/access")",
         R"(request.method == "GET" && request.target == "/api/v1/management")",
         R"code(return response(404, R"({"error":"not_found"})"))code"});
    const auto main = sources.check("src/main/hub.cpp", {"DC24H_STAGE4_PRIVATE_AUTH_ACK",
        "make_api(logger, settings, database_options, database_enabled, stage4_private_auth"});
    const auto api = sources.check("src/main/api.cpp", {"dc24h::api::public_account_access_handler(database_options)"});
    sources.expect(std::regex_search(main, std::regex(R"(\bdatabase_enabled\s*=\s*settings\.database\.enabled\s*;)")),
                   "Hub does not read the database policy from settings");
    sources.expect(std::regex_search(api, std::regex(
        R"(\bdatabase_enabled\s*&&\s*stage4_private_auth\s*\?\s*)"
        R"(dc24h::api::public_account_access_handler\(database_options\)\s*:\s*dc24h::api::AccountHandler\{\})")),
        "Private auth requires both configuration guards");

    sources.check("config/dc24h.eu.service.example",
        {"EnvironmentFile=@WEBADMIN_CONFIG@/stage4-activation.env", "RuntimeDirectoryMode=0700",
         "LoadCredential=stage4-runtime.json:", "NoNewPrivileges=true", "ProtectSystem=strict",
         "ExecStart=/opt/dc24h/bin/dc24h-service"},
        {"Environment=DC24H_API_TOKEN_FILE", "Environment=DC24H_STAGE4_STARTUP_ACK=", "ExecStart=/usr/bin/sudo"});
    sources.check("src/service/main.cpp",
        {R"("DC24H_STAGE4_BRIDGE_SOCKET=)", R"(unprivileged(web.uid, web.gid, {(install / "node24/bin/node")",
         R"({"bridge", unprivileged(hub.uid, web.gid,)", "bin/dc24h-stage4-webadmin-bridge"}, {"python3"});
    sources.check("src/operations/stage4/webadmin_bridge.cpp", {"SO_PEERCRED", "constexpr std::array routes"});
    sources.check("webadmin/server/public-main.ts", {"publicBridgeCredentials(process.env)"}, {"credentials(process.env)"});
    sources.check("webadmin/server/public-bridge-credentials.ts", {"env.DC24H_API_TOKEN_FILE"});
}

void hosted_job_boundaries(SourceChecks& sources) {
    const auto installer = sources.check("src/operations/installer/stage4.cpp",
        {R"code(env_equals("GITHUB_ACTIONS", "true") && env_equals("RUNNER_ENVIRONMENT", "github-hosted"))code",
         R"code(run({apparmor_parser, "-r", msmtp_profile}))code",
         "reload_msmtp_profile();", R"("/etc/apparmor.d/local")", "return error.status"});
    const auto configure = installer.find("void configure_msmtp_apparmor");
    sources.expect(configure != installer.npos &&
                   installer.find(R"("github-hosted")", configure) < installer.find(R"("/etc/apparmor.d/local")", configure),
                   "Hosted exception must precede changes to AppArmor policy");
    sources.check(stage4_workflow,
        {R"("GITHUB_ACTIONS=$GITHUB_ACTIONS")", R"("RUNNER_ENVIRONMENT=$RUNNER_ENVIRONMENT")",
         R"("GITHUB_ACTIONS=$GITHUB_ACTIONS" "RUNNER_ENVIRONMENT=$RUNNER_ENVIRONMENT")"});
    sources.check("scripts/stage4_test_database.cpp",
        {R"(environment("GITHUB_ACTIONS") == "true")", R"(environment("RUNNER_ENVIRONMENT") == "github-hosted")",
         R"(os_release_value("ID") == "ubuntu" && os_release_value("VERSION_ID") == "26.04")",
         R"("/var/lib/mariadb")", R"(return root / "stage4-fixture")",
         R"("--reuid=mysql", "--regid=mysql", "--init-groups")", R"(arguments.emplace_back("--user=mysql"))",
         R"(fs::path("/run/mysqld") / (scratch_.path.filename().string() + ".sock"))",
         R"("install", "-d", "-m", "0755", "-o", "mysql", "-g", "mysql", "/run/mysqld")",
         R"("mariadbd")", R"("mariadb-install-db")", R"("--skip-networking")"},
        {"apparmor_parser", "aa-disable", "aa-complain"});
    sources.check("webadmin/server/stage4-bootstrap-config.ts", {R"(requireField("MARIADB_SOCKET", /^\/run\/)"});
    for (const auto workflow : {".github/workflows/build.yml", ".github/workflows/stage4-ubuntu-vm-validation.yml",
                                stage4_workflow}) {
        sources.check(workflow, {"npx playwright install chromium"}, {"playwright install --with-deps"});
    }
    const auto stage3 = sources.check(".github/workflows/public-stage3-qualification.yml", {},
                                      {"apt-get ", "--allow-unauthenticated"});
    sources.expect(count_text(stage3, "bash .github/scripts/install-ci-deps.sh") >= 2,
                   "Stage III package jobs must use the shared APT helper");
    sources.check(".github/scripts/install-ci-deps.sh",
        {R"(Dir::Etc::sourcelist=${ubuntu_apt_source})", "Dir::Etc::sourceparts=-",
         R"(apt-get "${apt_network_options[@]}" -o APT::Update::Error-Mode=any update)"},
        {"--allow-unauthenticated"});
}

void replace_all(std::string& text, std::string_view old, std::string_view replacement) {
    for (auto position = text.find(old); position != text.npos; position = text.find(old, position + replacement.size())) {
        text.replace(position, old.size(), replacement);
    }
}

std::string variable(const char* name) {
    const auto* value = std::getenv(name);
    require(value != nullptr, "Missing APT fixture environment");
    return value;
}

int fake_apt(const Arguments& args) {
    const auto history_path = fs::path(variable("DC24H_APT_HISTORY"));
    auto history = fs::exists(history_path) ? Json::parse(read_file(history_path)) : Json::array();
    const auto kind = std::ranges::find_if(args, [](std::string_view arg) {
        return arg == "indextargets" || arg == "update" || arg == "install";
    });
    require(kind != args.end(), "Unexpected APT invocation");
    const bool downloading = std::ranges::find(args, "--download-only") != args.end();
    const std::string action = *kind == "install" && downloading ? "download" : *kind;
    constexpr std::string_view prefix = "Dir::Etc::sourcelist=";
    const auto scoped = std::ranges::find_if(args, [&](std::string_view arg) { return arg.starts_with(prefix); });

    fs::path source;
    std::string content;
    if (scoped != args.end()) {
        source = scoped->substr(prefix.size());
        content = read_file(source);
    }
    const auto previous = static_cast<std::size_t>(std::ranges::count_if(history, [&](const Json& call) {
        return call.at(0) == action;
    }));
    history.push_back(Json::array({action, source.string(), content, args}));
    write_private_file(history_path, history.dump());

    if (*kind == "indextargets") {
        require(args.size() >= 3 && Arguments(args.end() - 3, args.end()) ==
                Arguments{"--no-release-info", "--format", "$(IDENTIFIER)"}, "Unexpected index options");
        std::cout << Json::parse(variable("DC24H_APT_INDEX_RESULTS")).at(previous).get<std::string>() << '\n';
        return 0;
    }
    if (*kind == "update") {
        return Json::parse(variable("DC24H_APT_UPDATES")).at(previous).get<int>();
    }
    const bool cache_only = std::ranges::find(args, "--no-download") != args.end();
    require(downloading != cache_only, "APT must use --download-only for acquisition and --no-download for installation");
    require(args.size() >= 4 && Arguments(args.end() - 4, args.end()) ==
            Arguments{"install", "-y", "--no-install-recommends", "test-package"}, "Unexpected install options");
    if (downloading) {
        return Json::parse(variable("DC24H_APT_DOWNLOADS")).at(previous).get<int>();
    }
    return Json::parse(variable("DC24H_APT_INSTALL_STATUS")).get<int>();
}

struct AptFixture {
    TestDirectory work{"dc24h-apt-fixture"};
    fs::path source = work.path / "sources.list.d/ubuntu.sources";
    fs::path script = work.path / "install.sh";
    fs::path history_path = work.path / "calls.json";

    AptFixture(const fs::path& root, const fs::path& binary, std::string_view codename) {
        const auto os_release = work.path / "os-release";
        write_private_file(os_release, "ID=ubuntu\nVERSION_CODENAME=" + std::string(codename) + '\n');
        fs::create_directory(source.parent_path());

        auto installer = read_file(root / ".github/scripts/install-ci-deps.sh");
        replace_all(installer, "/etc/os-release", os_release.string());
        replace_all(installer, "/etc/apt/sources.list", (work.path / "sources.list").string());
        write_private_file(script, installer);

        const auto shim = [&](std::string_view name, std::string_view body) {
            const auto path = work.path / name;
            write_private_file(path, body);
            fs::permissions(path, fs::perms::owner_all, fs::perm_options::replace);
        };
        shim("sudo", "#!/bin/sh\nshift\nexec \"$@\"\n");
        shim("sleep", "#!/bin/sh\nexit 0\n");
        fs::create_symlink(binary, work.path / "apt-get");
    }

    std::pair<CapturedCommand, Json> run(bool hosted, const Json& indexes, const Json& updates,
                                         const Json& downloads, int install_status = 0) {
        const auto result = capture({"/bin/bash", script.string(), "test-package"}, 10s, {},
            {"PATH=" + work.path.string() + ':' + variable("PATH"),
             hosted ? "GITHUB_ACTIONS=true" : "GITHUB_ACTIONS=false",
             hosted ? "RUNNER_ENVIRONMENT=github-hosted" : "RUNNER_ENVIRONMENT=",
             "DC24H_APT_HISTORY=" + history_path.string(), "DC24H_APT_INDEX_RESULTS=" + indexes.dump(),
             "DC24H_APT_UPDATES=" + updates.dump(), "DC24H_APT_DOWNLOADS=" + downloads.dump(),
             "DC24H_APT_INSTALL_STATUS=" + std::to_string(install_status)});
        return {result, fs::exists(history_path) ? Json::parse(read_file(history_path)) : Json::array()};
    }
};

std::vector<std::string> call_order(const Json& history) {
    std::vector<std::string> order;
    for (const auto& call : history) {
        order.push_back(call.at(0).get<std::string>());
    }
    return order;
}

std::pair<CapturedCommand, Json> run_hosted_apt(const fs::path& root, const fs::path& binary,
    const std::optional<std::string>& original, std::string_view codename, const Json& indexes,
    const Json& downloads = {0}) {
    AptFixture fixture(root, binary, codename);
    if (original) {
        write_private_file(fixture.source, *original);
    }
    auto [result, calls] = fixture.run(true, indexes, {0}, downloads);
    if (original) {
        require(read_file(fixture.source) == *original, "APT modified the runner's Ubuntu sources");
    } else {
        require(!fs::exists(fixture.source), "APT created a runner source file");
    }
    for (const auto& call : calls) {
        require(!fs::exists(call.at(1).get<std::string>()), "Temporary APT source was not cleaned up");
        const auto args = call.at(3).get<Arguments>();
        require(std::ranges::find(args, "Dir::Etc::sourceparts=-") != args.end(), "APT enabled other source files");
    }
    return {std::move(result), std::move(calls)};
}

void same_sources(const Json& calls, std::size_t selected_probe) {
    const auto& probe = calls.at(selected_probe);
    for (auto index = selected_probe + 1; index < calls.size(); ++index) {
        const auto& call = calls.at(index);
        require(probe.at(1) == call.at(1) && probe.at(2) == call.at(2), "APT selected inconsistent sources");
    }
}

void apt_uses_https(const fs::path& root, const fs::path& binary) {
    const std::string original =
        "Types: deb\nURIs: mirror+file:/etc/apt/apt-mirrors.txt http://us-east-1.ec2.archive.ubuntu.com/ubuntu/\n"
        "Suites: noble noble-updates\nComponents: main universe\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n"
        "\nTypes: deb\nURIs: http://security.ubuntu.com/ubuntu\nSuites: noble-security\n"
        "Components: main\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n";
    const auto [result, calls] = run_hosted_apt(root, binary, original, "noble", {"Packages"}, {100, 0});
    result.expect(0);
    require(call_order(calls) == Arguments{"indextargets", "update", "download", "download", "install"},
            "Unexpected hosted APT order");
    same_sources(calls, 0);
    const auto update = calls.at(1).at(3).get<Arguments>();
    require(std::ranges::find(update, "APT::Update::Error-Mode=any") != update.end(), "APT update can use stale indexes");
    for (auto index = std::size_t{2}; index < calls.size(); ++index) {
        const auto args = calls.at(index).at(3).get<Arguments>();
        require(std::ranges::find(args, "APT::Update::Error-Mode=any") == args.end(), "Unexpected APT install option");
    }

    auto expected = original;
    replace_all(expected, "mirror+file:/etc/apt/apt-mirrors.txt", "https://archive.ubuntu.com/ubuntu/");
    replace_all(expected, "http://us-east-1.ec2.archive.ubuntu.com/ubuntu/", "https://archive.ubuntu.com/ubuntu/");
    replace_all(expected, "http://security.ubuntu.com/ubuntu", "https://security.ubuntu.com/ubuntu/");
    require(calls.at(1).at(2) == expected, "APT did not normalize the runner URLs to HTTPS");
}

void apt_fallback(const fs::path& root, const fs::path& binary) {
    const std::string default_source = "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu/\n"
        "Suites: resolute\nComponents: main\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n";
    auto source_only = default_source;
    replace_all(source_only, "Types: deb", "Types: deb-src");
    const std::vector<std::pair<std::optional<std::string>, Json>> cases{
        {std::nullopt, {"Packages"}}, {"", {"Packages"}},
        {default_source + "Enabled: no\n", {"", "Packages"}}, {source_only, {"Sources", "Packages"}},
    };
    for (const auto& [original, targets] : cases) {
        const auto [result, calls] = run_hosted_apt(root, binary, original, "resolute", targets);
        result.expect(0);
        auto expected_order = Arguments(targets.size(), "indextargets");
        expected_order.insert(expected_order.end(), {"update", "download", "install"});
        require(call_order(calls) == expected_order, "Unexpected hosted fallback APT order");
        const auto& probe = calls.at(targets.size() - 1);
        const auto& update = calls.at(targets.size());
        same_sources(calls, targets.size() - 1);
        require(update.at(2) == "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu/\n"
                "Suites: resolute resolute-updates resolute-backports resolute-security\n"
                "Components: main restricted universe multiverse\n"
                "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n", "Unexpected fallback source");
        if (targets.size() == 2) {
            require(calls.at(0).at(1) != probe.at(1), "APT reused the rejected sources file");
        }
    }
    const auto [result, calls] = run_hosted_apt(root, binary, std::nullopt, "resolute", {""});
    result.expect(1);
    require(call_order(calls) == Arguments{"indextargets"}, "APT proceeded with no index targets");
    contains(result.err, "Refusing package installation");
}

void apt_retries(const fs::path& root, const fs::path& binary) {
    struct Case { Json updates; Json downloads; int install; int status; Arguments calls; };
    const std::vector<Case> cases{
        {{0}, {0}, 0, 0, {"update", "download", "install"}},
        {{124, 0}, {0}, 0, 0, {"update", "update", "download", "install"}},
        {{100, 0}, {0}, 0, 0, {"update", "update", "download", "install"}},
        {{124, 124}, {}, 0, 124, {"update", "update"}},
        {{100, 124}, {}, 0, 124, {"update", "update"}},
        {{0}, {124, 100, 0}, 0, 0, {"update", "download", "download", "download", "install"}},
        {{0}, {124, 100, 124}, 0, 124, {"update", "download", "download", "download"}},
        {{0}, {0}, 100, 100, {"update", "download", "install"}},
        {{0}, {0}, 124, 124, {"update", "download", "install"}},
    };
    for (const auto& fixture : cases) {
        AptFixture apt(root, binary, "noble");
        const auto [result, calls] = apt.run(false, Json::array(), fixture.updates, fixture.downloads, fixture.install);
        result.expect(fixture.status);
        require(call_order(calls) == fixture.calls, "Unexpected APT retry or install");
        require(result.out.empty(), "APT helper wrote unexpected stdout");
        if (fixture.calls.back() == "update") {
            contains(result.err, "refusing package installation");
        } else if (fixture.calls.back() == "download") {
            contains(result.err, "APT archive download attempts exhausted; refusing installation");
        }
    }
}
} // namespace

int main(int argc, char** argv) {
    if (fs::path(argv[0]).filename() == "apt-get") {
        try {
            return fake_apt(Arguments(argv + 1, argv + argc));
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 99;
        }
    }
    return beta_test::test_main([&] {
        require(argc == 2, "Expected the source tree");
        const auto binary = fs::canonical("/proc/self/exe");
        SourceChecks sources(argv[1]);
        public_gateway(sources);
        owner_design(sources);
        private_authentication(sources);
        hosted_job_boundaries(sources);
        sources.finish();
        apt_uses_https(sources.root(), binary);
        apt_fallback(sources.root(), binary);
        apt_retries(sources.root(), binary);
    });
}
