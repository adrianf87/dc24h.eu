#include "stage4.hpp"
#include "release.hpp"

#include "../command.hpp"
#include "support.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <memory>
#include <spawn.h>
#include <stdexcept>
#include <string_view>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace dc24h::installer {
namespace {
namespace fs = std::filesystem;
using nlohmann::json;
using Args = std::vector<std::string>;

const fs::path target("/opt/dc24h");
const fs::path unit_directory("/etc/systemd/system");
constexpr auto assets_directory = "/usr/local/share/dc24h/stage4";
constexpr auto bootstrap = "/usr/local/sbin/dc24h-stage4-init";
constexpr auto sysusers = "/etc/sysusers.d/dc24h-stage4-webadmin.conf";
constexpr auto apache = "/etc/apache2/sites-available/dc24h-stage4-webadmin.conf";
constexpr auto apparmor_parser = "/usr/sbin/apparmor_parser";
const fs::path msmtp_profile("/etc/apparmor.d/usr.bin.msmtp");
constexpr auto remote_build = "build:remote:ci";
constexpr auto remote_tools_build = "build:remote:tools";
constexpr auto remote_bundle = "remote-main.mjs";
constexpr std::array remote_tools{"remote-private-init.mjs", "remote-mfa-tool.mjs", "remote-passkey-recovery.mjs"};
constexpr std::array public_assets{"index.html", "panel.css", "panel.js", "panel-react.js", "zasady.html"};
constexpr std::array compatibility_scripts{"stage4_webadmin_bridge.py", "stage4_maxminddb.py"};

constexpr auto apache_site_js = R"js(
import { pathToFileURL } from "node:url";
const [source, port, mode, hostname, bindAddress, certificate, privateKey, scheme] = process.argv.slice(2);
const { approvedStage4Origin, prepareStage4ApacheSite, webAdminOrigin } =
  await import(pathToFileURL(source + "/webadmin/server/stage4-apache-site.ts"));
try {
  const custom = hostname || bindAddress || certificate || privateKey;
  const origin = custom ? webAdminOrigin(hostname, port, scheme) : approvedStage4Origin(port);
  if (!origin) throw Error(custom ? "Invalid WebAdmin hostname or port" :
    "Select Stage IV public port 7178 (Ubuntu) or 7278 (historical Debian)");
  const state = prepareStage4ApacheSite(origin, source + "/config/apache2-webadmin-public.conf.example",
    mode === "publish", undefined, custom ? { bindAddress, certificate, privateKey } : undefined);
  if (mode === "publish") console.log(`Stage IV: Apache site ${state} for ${origin}`);
} catch (error) {
  console.error("Stage IV: " + error.message);
  process.exitCode = 1;
}
)js";

constexpr auto usage =
    "Usage: dc24h-install-support stage4-install --source SOURCE [--manifest-out PATH] "
    "[--scheme http|https] [--hub-home PATH] [--prepared] NODE24_DIRECTORY CMAKE_BUILD_DIRECTORY PUBLIC_PORT "
    "[HOSTNAME BIND_IPV4 FULLCHAIN PRIVATE_KEY]";

struct Options {
    fs::path source;
    fs::path manifest;
    std::optional<std::string> hub_home;
    bool prepared = false;
    std::string scheme = "https";
    fs::path node;
    fs::path build;
    std::string port;
    std::array<std::string, 4> endpoints;
};

Options options(std::span<char*> arguments) {
    Options result;
    Args positional;
    bool scheme_seen = false;
    for (std::size_t index = 0; index < arguments.size(); ++index) {
        const std::string_view argument = arguments[index];
        const auto value = [&] {
            if (++index >= arguments.size() || std::string_view(arguments[index]).starts_with("--")) {
                throw std::invalid_argument(usage);
            }
            return std::string(arguments[index]);
        };
        if (argument == "--source" && result.source.empty()) {
            result.source = value();
        } else if (argument == "--manifest-out" && result.manifest.empty()) {
            result.manifest = value();
        } else if (argument == "--hub-home" && !result.hub_home) {
            result.hub_home = value();
        } else if (argument == "--scheme" && !scheme_seen) {
            result.scheme = value();
            scheme_seen = true;
        } else if (argument == "--prepared" && !result.prepared) {
            result.prepared = true;
        } else if (argument.starts_with("--")) {
            throw std::invalid_argument(usage);
        } else {
            positional.emplace_back(argument);
        }
    }
    const auto custom = positional.size() == 7;
    if (::geteuid() != 0 || result.source.empty() || (positional.size() != 3 && !custom) ||
        (result.scheme != "https" && !(result.scheme == "http" && custom))) {
        throw std::invalid_argument(usage);
    }
    result.source = fs::canonical(result.source);
    result.node = fs::canonical(positional[0]) / "bin/node";
    result.build = fs::canonical(positional[1]);
    result.port = positional[2];
    if (custom) {
        std::copy(positional.begin() + 3, positional.end(), result.endpoints.begin());
    }
    return result;
}

class CommandError : public std::runtime_error {
public:
    CommandError(const std::string& command, int result)
        : std::runtime_error(command + " failed with exit status " + std::to_string(result)), status(result) {}
    int status;
};

class SpawnActions {
public:
    SpawnActions() {
        if (::posix_spawn_file_actions_init(&value) != 0) {
            throw std::runtime_error("Cannot initialize installer command");
        }
    }
    ~SpawnActions() { ::posix_spawn_file_actions_destroy(&value); }
    SpawnActions(const SpawnActions&) = delete;
    SpawnActions& operator=(const SpawnActions&) = delete;
    posix_spawn_file_actions_t value{};
};

void run(Args command, const fs::path& cwd = {}, std::string_view input = {}) {
    SpawnActions actions;
    const auto close = [](std::FILE* file) { (void)std::fclose(file); };
    std::unique_ptr<std::FILE, decltype(close)> data(nullptr, close);
    if (!input.empty()) {
        data.reset(std::tmpfile());
        if (!data || std::fwrite(input.data(), 1, input.size(), data.get()) != input.size() ||
            std::fflush(data.get()) != 0 || std::fseek(data.get(), 0, SEEK_SET) != 0 ||
            ::posix_spawn_file_actions_adddup2(&actions.value, ::fileno(data.get()), STDIN_FILENO) != 0 ||
            ::posix_spawn_file_actions_addclose(&actions.value, ::fileno(data.get())) != 0) {
            throw std::runtime_error("Cannot prepare installer command input");
        }
    }
    if (!cwd.empty() && ::posix_spawn_file_actions_addchdir_np(&actions.value, cwd.c_str()) != 0) {
        throw std::runtime_error("Cannot set installer command working directory");
    }
    std::vector<char*> argv;
    for (auto& argument : command) {
        argv.push_back(argument.data());
    }
    argv.push_back(nullptr);
    pid_t pid{};
    const auto error = ::posix_spawnp(&pid, argv.front(), &actions.value, nullptr, argv.data(), environ);
    if (error != 0) {
        throw std::system_error(error, std::generic_category(), command.front());
    }
    int status{};
    pid_t waited{};
    do {
        waited = ::waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited != pid) {
        throw std::runtime_error("Cannot wait for " + command.front());
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        throw CommandError(command.front(), WIFSIGNALED(status) ? 128 + WTERMSIG(status) : WEXITSTATUS(status));
    }
}

void apache_site(const Options& config, std::string mode) {
    Args command{config.node, "--input-type=module", "-", config.source, config.port, std::move(mode)};
    command.insert(command.end(), config.endpoints.begin(), config.endpoints.end());
    command.push_back(config.scheme);
    run(std::move(command), {}, apache_site_js);
}

void check_units() {
    for (const auto& unit : installation_units()) {
        const auto state = operations::command({"systemctl", "show", "-p", "ActiveState", "--value", unit});
        if (!state) {
            throw std::invalid_argument("Cannot read the state of " + unit);
        }
        if (*state != "inactive") {
            throw std::invalid_argument("Stop " + unit + " before installing replacement programs");
        }
    }
    check_remote_gateway_stopped();
}

bool env_equals(const char* key, std::string_view value) {
    const auto* supplied = std::getenv(key);
    return supplied && supplied == value;
}

const fs::path& apparmor_policy() {
    static const fs::path policy("/etc/apparmor.d/local/usr.bin.msmtp");
    return policy;
}

bool includes_line(const fs::path& path, const std::string& expected) {
    std::ifstream input(path);
    for (std::string line; std::getline(input, line);) {
        if (line == expected) {
            return true;
        }
    }
    return false;
}

void configure_msmtp_apparmor(const std::string& rule) {
    std::cout << "Stage IV: reviewing optional msmtp AppArmor profile\n";
    if (env_equals("GITHUB_ACTIONS", "true") && env_equals("RUNNER_ENVIRONMENT", "github-hosted")) {
        std::cout << "Stage IV: hosted CI: no host AppArmor policy changes\n";
        return;
    }
    if (!fs::is_regular_file(msmtp_profile) || ::access(apparmor_parser, X_OK) != 0) {
        return;
    }
    run({"install", "-d", "-m", "0755", "/etc/apparmor.d/local"});
    const auto& policy = apparmor_policy();
    struct stat status{};
    if (::lstat(policy.c_str(), &status) == 0) {
        if (!S_ISREG(status.st_mode) || status.st_uid != 0) {
            throw std::invalid_argument("Unsafe local msmtp AppArmor policy");
        }
    } else if (errno != ENOENT) {
        throw std::system_error(errno, std::generic_category(), "Cannot inspect local msmtp AppArmor policy");
    }
    if (!includes_line(policy, rule)) {
        std::ofstream output(policy, std::ios::app);
        output.exceptions(std::ios::badbit | std::ios::failbit);
        output << '\n' << rule << '\n';
        output.close();
    }
    reload_msmtp_profile();
    std::cout << "Stage IV: msmtp AppArmor policy installed\n";
}

void add_file(json& manifest, const char* component, const fs::path& destination, const fs::path& source) {
    manifest.push_back({{"component", component}, {"installed_path", destination.string()},
        {"source_path", source.string()}, {"is_secret", false}});
}

json webadmin_package(const fs::path& source) {
    std::ifstream input(source / "webadmin/package.json");
    return input ? json::parse(input) : json::object();
}

bool has_webadmin_script(const fs::path& source, const char* name) {
    const auto package = webadmin_package(source);
    const auto scripts = package.find("scripts");
    return scripts != package.end() && scripts->contains(name);
}

void require_release_file(const fs::path& source) {
    if (!fs::is_regular_file(source)) {
        throw std::invalid_argument("Missing release file: " + source.string());
    }
    if (fs::file_size(source) == 0) {
        throw std::invalid_argument("Empty release file: " + source.string());
    }
}

std::vector<Args> release_file_copies(const fs::path& checkout, const fs::path& build, const json& manifest) {
    std::vector<Args> copies;
    copies.reserve(manifest.size());
    for (const auto& entry : manifest) {
        const fs::path destination(entry.at("installed_path").get<std::string>());
        const fs::path input(entry.at("source_path").get<std::string>());
        const auto component = entry.at("component").get<std::string>();
        const bool program = input.begin() != input.end() && *input.begin() == "build";
        const bool executable = program || component == "runtime" || destination == bootstrap;
        const auto source = program ? build / input.filename() : checkout / input;
        require_release_file(source);
        if (component == "apache" || component == "systemd") {
            continue;
        }
        copies.push_back({"install", "-m", executable ? "0755" : "0644", source, destination});
    }
    return copies;
}

void install_files(const Options& config, const json& manifest, const std::string& rule) {
    auto copies = release_file_copies(config.source, config.build, manifest);
    run({"install", "-d", "-m", "0755", target / "bin", target / "node24/bin", target / "scripts", target / "config",
        target / "database/stage4", target / "webadmin/dist", assets_directory, "/etc/sysusers.d"});
    for (auto& copy : copies) {
        run(std::move(copy));
    }
    const auto path = "PATH=" + config.node.parent_path().string() + ":/usr/bin:/bin";
    run({"/usr/bin/env", path, "npm", "ci", "--omit=dev", "--no-audit", "--no-fund"}, target / "webadmin");
    run({"systemd-sysusers", sysusers});
    configure_msmtp_apparmor(rule);
}

void write_inventory(const fs::path& output, json manifest, const std::string& rule) {
    std::vector<fs::path> npm_files;
    for (const auto& entry : fs::recursive_directory_iterator(target / "webadmin/node_modules")) {
        const auto type = entry.symlink_status().type();
        if (type == fs::file_type::regular || type == fs::file_type::symlink) {
            npm_files.push_back(entry.path());
        }
    }
    std::sort(npm_files.begin(), npm_files.end());
    for (const auto& path : npm_files) {
        add_file(manifest, "webadmin", path, fs::is_symlink(path) ? "generated:npm-ci-link" : "generated:npm-ci-omit-dev");
    }
    const auto& policy = apparmor_policy();
    if (fs::is_regular_file(fs::symlink_status(policy)) && includes_line(policy, rule)) {
        add_file(manifest, "config", policy, "generated:msmtp-apparmor-policy");
    }
    std::ofstream stream(output);
    stream.exceptions(std::ios::badbit | std::ios::failbit);
    stream << manifest.dump(2) << '\n';
    stream.close();
}
} // namespace

void reload_msmtp_profile() {
    if (fs::is_regular_file(msmtp_profile) && ::access(apparmor_parser, X_OK) == 0 &&
        fs::is_directory("/sys/kernel/security/apparmor") &&
        !fs::exists(fs::symlink_status("/etc/apparmor.d/disable/usr.bin.msmtp"))) {
        run({apparmor_parser, "-r", msmtp_profile});
    }
}

void validate_stage4_release_files(const fs::path& checkout, const fs::path& build, const json& manifest) {
    (void)release_file_copies(checkout, build, manifest);
    const auto unit = release_services(checkout).at("units").at(0).get<std::string>();
    require_release_file(checkout / "config" / (unit + ".example"));
    const auto features = release_features(checkout);
    if (features.at("profile") == true && features.at("language") == true) {
        for (const auto* code : hub_language_codes) {
            require_release_file(checkout / "languages" / code / "messages.tsv");
        }
    }
}

fs::path stage4_webadmin_bundle_directory(const fs::path& source) {
    const auto package = webadmin_package(source);
    const auto directory = package.value("config", json::object()).value("stage4_bundle_dir", std::string("dist"));
    if (directory != "dist" && directory != "dist-server") {
        throw std::invalid_argument("Unsupported Stage IV WebAdmin bundle directory");
    }
    return fs::path("webadmin") / directory;
}

std::vector<std::string> stage4_webadmin_build_scripts(const fs::path& source) {
    Args scripts{"typecheck", "build:public:ci", "build:stage4-init"};
    if (has_webadmin_script(source, remote_build)) {
        scripts.emplace_back(remote_build);
    }
    if (has_webadmin_script(source, remote_tools_build)) {
        scripts.emplace_back(remote_tools_build);
    }
    return scripts;
}

json planned_manifest(const fs::path& source, const fs::path& node) {
    const auto services = release_services(source);
    json manifest = json::array();
    add_file(manifest, "runtime", target / "node24/bin/node", node);
    for (const auto& program : services.at("programs").get<Args>()) {
        add_file(manifest, "hub", target / "bin" / program, fs::path("build") / program);
    }
    const bool native = fs::is_regular_file(source / "src/operations/installer/stage4_init.cpp");
    add_file(manifest, native ? "hub" : "script", bootstrap,
             native ? "build/dc24h-stage4-init" : "scripts/dc24h_stage4_init.py");
    if (!fs::is_regular_file(source / "src/operations/stage4/bridge_main.cpp")) {
        for (const auto* script : compatibility_scripts) {
            const auto path = fs::path("scripts") / script;
            if (fs::is_regular_file(source / path)) {
                add_file(manifest, "script", target / path, path);
            }
        }
    }
    const auto migrations = stage4_migrations(source);
    if (migrations.empty()) {
        throw std::invalid_argument("No Stage IV SQL migrations found");
    }
    for (const auto& migration : migrations) {
        add_file(manifest, "database", target / "database/stage4" / migration.filename(),
                 fs::path("database/stage4") / migration.filename());
    }
    for (const auto* file : {"package.json", "package-lock.json"}) {
        const auto path = fs::path("webadmin") / file;
        add_file(manifest, "webadmin", target / path, path);
    }
    const auto bundle_directory = stage4_webadmin_bundle_directory(source);
    for (const auto* bundle : {"public-main.mjs", "stage4-init.mjs"}) {
        add_file(manifest, "webadmin", target / "webadmin/dist" / bundle, bundle_directory / bundle);
    }
    if (has_webadmin_script(source, remote_build)) {
        add_file(manifest, "webadmin", target / "webadmin/dist" / remote_bundle, bundle_directory / remote_bundle);
        for (const auto* name : {"apache2-webadmin-remote.conf.example", "dc24h-remote-gateway.service.example"}) {
            const auto path = fs::path("config") / name;
            add_file(manifest, "config", target / path, path);
        }
    }
    if (has_webadmin_script(source, remote_tools_build)) {
        for (const auto* bundle : remote_tools) {
            add_file(manifest, "webadmin", target / "webadmin/dist" / bundle, bundle_directory / bundle);
        }
    }
    for (const auto* asset : public_assets) {
        const auto path = fs::path("webadmin/public-stage4") / asset;
        if (native || fs::is_regular_file(source / path)) {
            add_file(manifest, "webadmin", fs::path(assets_directory) / asset, path);
        }
    }
    add_file(manifest, "config", sysusers, "config/dc24h-stage4-webadmin.sysusers.example");
    for (const auto* file : {"dc24h-control.service.example", "dc24h-control.sysusers.example",
                             "49-dc24h-control.rules.example", "apache2-webadmin.conf.example",
                             "apache2-webadmin-https.conf.example", "apache2-webadmin-https-proxy.conf.example"}) {
        const auto path = fs::path("config") / file;
        if (fs::is_regular_file(source / path)) {
            add_file(manifest, "config", target / path, path);
        }
    }
    add_file(manifest, "apache", apache, "config/apache2-webadmin-public.conf.example");
    const auto units = services.at("units").get<Args>();
    if (units == Args{unified_unit}) {
        if (!fs::is_regular_file(source / "src/service/main.cpp")) {
            add_file(manifest, "script", target / "scripts/dc24h_service.py", "scripts/dc24h_service.py");
        }
        if (fs::is_regular_file(source / "scripts/dc24h_certificates.py")) {
            add_file(manifest, "script", target / "scripts/dc24h_certificates.py", "scripts/dc24h_certificates.py");
        }
    } else {
        for (auto unit = units.begin() + 1; unit != units.end(); ++unit) {
            add_file(manifest, "systemd", unit_directory / *unit, fs::path("config") / (*unit + ".example"));
        }
    }
    return manifest;
}

int stage4_install(std::span<char*> arguments) {
    if (arguments.size() == 1 && std::string_view(arguments.front()) == "--help") {
        std::cout << usage << '\n';
        return 0;
    }
    try {
        const auto config = options(arguments);
        const auto paths = install_paths(config.hub_home);
        if (config.hub_home) {
            check_home(*config.hub_home, false);
        }
        const auto version = operations::command({config.node, "--version"});
        if (!version || !version->starts_with("v24.")) {
            throw std::invalid_argument("Node 24 LTS required");
        }
        apache_site(config, "check");
        check_units();
        if (!config.prepared) {
            const auto path = "PATH=" + config.node.parent_path().string() + ":/usr/bin:/bin";
            const auto web = config.source / "webadmin";
            run({"/usr/bin/env", path, "npm", "ci", "--no-audit", "--no-fund"}, web);
            for (const auto& script : stage4_webadmin_build_scripts(config.source)) {
                run({"/usr/bin/env", path, "npm", "run", script}, web);
            }
            check_units();
            apache_site(config, "check");
        }
        const auto manifest = planned_manifest(config.source, config.node);
        const fs::path mail = paths.at("web_mail").get<std::string>();
        const auto rule = "owner " + (mail / ".msmtprc").string() + " r,";
        install_files(config, manifest, rule);
        apache_site(config, "publish");
        if (!config.manifest.empty()) {
            write_inventory(config.manifest, manifest, rule);
        }
        return 0;
    } catch (const CommandError& error) {
        std::cerr << "Stage IV: " << error.what() << '\n';
        return error.status;
    } catch (const std::invalid_argument& error) {
        std::cerr << "Stage IV: " << error.what() << '\n';
        return 2;
    } catch (const std::exception& error) {
        std::cerr << "Stage IV: " << error.what() << '\n';
        return 1;
    }
}
} // namespace dc24h::installer
