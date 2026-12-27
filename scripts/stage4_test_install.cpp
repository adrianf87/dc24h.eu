#include "beta_test_support.hpp"

#include <algorithm>
#include <regex>
#include <sys/stat.h>
#include <tuple>
#include <unistd.h>

namespace {
using namespace beta_test;
using Strings = std::vector<std::string>;
const fs::path site = "/etc/apache2/sites-available/dc24h-stage4-webadmin.conf";
const fs::path enabled = "/etc/apache2/sites-enabled/dc24h-stage4-webadmin.conf";

bool present(const fs::path& path) {
    return fs::symlink_status(path).type() != fs::file_type::not_found;
}

auto signature(const fs::path& path) {
    struct stat state{};
    require(::stat(path.c_str(), &state) == 0, "Cannot inspect fixture vhost metadata");
    return std::tuple(state.st_ino, state.st_mode & 07777U, state.st_uid, state.st_gid,
                      state.st_mtim.tv_sec, state.st_mtim.tv_nsec);
}

void verify_apache(const fs::path& fixture) {
    const auto replace_cert = [&](const std::string& text, const char* directive, const char* file) {
        const std::regex setting(std::string("^([ \\t]*") + directive + ") .*", std::regex::multiline);
        return std::regex_replace(text, setting, "$1 \"" + (fixture / file).string() + "\"");
    };
    const auto tls_site = replace_cert(replace_cert(read_file(site), "SSLCertificateFile", "fixture.pem"),
                                       "SSLCertificateKeyFile", "fixture.key");
    write_private_file(fixture / "site.conf", tls_site);
    auto config = "ServerRoot \"" + fixture.string() + "\"\nDefaultRuntimeDir \"" + fixture.string() +
        "\"\nErrorLog \"" + (fixture / "apache-error.log").string() + "\"\nServerName localhost\n";
    for (const std::string name : {"mpm_event", "authz_core", "ssl", "rewrite", "headers", "proxy", "proxy_http", "dir"}) {
        config += "LoadModule " + name + "_module /usr/lib/apache2/modules/mod_" + name + ".so\n";
    }
    config += "Include \"" + (fixture / "site.conf").string() + "\"\n";
    write_private_file(fixture / "apache.conf", config);
    run_command({"/usr/sbin/apache2", "-t", "-f", fixture / "apache.conf"}, fixture / "apache.log", "Apache syntax check");
}

int exercise(const fs::path& source, const fs::path& node, const fs::path& build) {
    require(!present(site) && !present(enabled), "Stage IV test vhost already exists");
    const TestDirectory directory("stage4-install");
    const auto& fixture = directory.path;
    run_command({"/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=stage4-install.test", "-out", fixture / "fixture.pem", "-keyout", fixture / "fixture.key"},
                fixture / "openssl.log", "Generate disposable TLS certificate");
    fs::permissions(fixture / "fixture.key", fs::perms::owner_read | fs::perms::owner_write);
    const auto example = source / "config/apache2-webadmin-public.conf.example";
    auto ubuntu = std::regex_replace(read_file(example), std::regex(":7278"), ":7178");
    ubuntu = std::regex_replace(ubuntu, std::regex("^Listen 7278$", std::regex::multiline), "Listen 7178");
    constexpr std::string_view legacy = "/etc/letsencrypt/live/server-747585786.dc24h.eu/";
    const auto first = ubuntu.find(legacy);
    require(first != ubuntu.npos, "Stage IV Apache fixture does not declare the certificate");
    ubuntu.replace(first, legacy.size(), "/etc/dc24h/tls/current/");
    ubuntu += "\n# Existing operator configuration\n";
    write_private_file(fixture / "ubuntu.conf", ubuntu);
    checked({"install", "-m", "0640", fixture / "ubuntu.conf", site});
    const auto original = signature(site);
    const auto install = [&](const fs::path& node_directory, const char* port, bool prepared = false) {
        std::vector<std::string> args{build / "dc24h-install-support", "stage4-install", "--source", source,
                                      "--manifest-out", fixture / "inventory.json"};
        if (prepared) {
            args.emplace_back("--prepared");
        }
        args.insert(args.end(), {node_directory, build, port});
        Child child(std::move(args), fixture / "install.log");
        return child.wait(10min, "Stage IV installer");
    };
    for (int repeat = 0; repeat < 2; ++repeat) {
        if (const auto status = install(node, "7178", repeat > 0); status != 0) {
            std::cerr << "Stage IV Ubuntu fixture install returned " << status << '\n'
                      << read_file(fixture / "install.log");
            return status;
        }
    }
    require(::access("/opt/dc24h/bin/dc24h-service-controller", X_OK) == 0,
            "Build 88 installer did not publish the standalone controller");
    for (const auto* name : {"dc24h-control.service.example", "dc24h-control.sysusers.example",
                             "49-dc24h-control.rules.example"}) {
        require(read_file(fs::path("/opt/dc24h/config") / name) == read_file(source / "config" / name),
                std::string("Build 88 installer did not publish ") + name);
    }
    const fs::path bundle = "/opt/dc24h/webadmin/dist/remote-main.mjs";
    const fs::path bundle_source = "webadmin/dist-server/remote-main.mjs";
    const auto inventory = Json::parse(read_file(fixture / "inventory.json"));
    require(std::ranges::any_of(inventory, [&](const auto& file) {
        return file.at("installed_path") == bundle.string() && file.at("source_path") == bundle_source.string() &&
               file.at("component") == "webadmin" && file.at("is_secret") == false;
    }), "Installed remote gateway is missing from the inventory");
    require(read_file(bundle) == read_file(source / bundle_source), "Installed remote gateway differs from the built bundle");
    Child gateway({"/usr/bin/env", "-i", "/opt/dc24h/node24/bin/node", bundle}, fixture / "remote.log");
    require(gateway.wait(10s, "Installed remote bundle") == 1 &&
            read_file(fixture / "remote.log").find("DC24H_REMOTE_ORIGIN is required") != std::string::npos,
            "Installed remote bundle failed to load with the runtime dependencies");
    for (const auto& [name, refusal] : {std::pair{"remote-private-init.mjs", "Offline gateway bootstrap refused"},
            std::pair{"remote-mfa-tool.mjs", "Offline MFA maintenance refused"},
            std::pair{"remote-passkey-recovery.mjs", "Private offline passkey recovery refused"}}) {
        const auto installed = bundle.parent_path() / name;
        const auto built = bundle_source.parent_path() / name;
        require(std::ranges::any_of(inventory, [&](const auto& file) {
            return file.at("installed_path") == installed.string() && file.at("source_path") == built.string() &&
                   file.at("component") == "webadmin" && file.at("is_secret") == false;
        }), "Installed offline tool is missing from the inventory");
        require(read_file(installed) == read_file(source / built), "Installed offline tool differs from the built bundle");
        Child tool({"/usr/bin/env", "-i", "/opt/dc24h/node24/bin/node", installed}, fixture / "offline-tool.log");
        require(tool.wait(10s, "Installed offline tool") == 1 &&
                read_file(fixture / "offline-tool.log").find(refusal) != std::string::npos,
                "Installed offline tool must refuse without explicit options");
    }
    require(read_file(site) == ubuntu && signature(site) == original, "Reinstall changed the existing Ubuntu vhost");
    verify_apache(fixture);
    require(install(node, "7278") != 0 && read_file(fixture / "install.log").find(
        "Stage IV Apache site does not match the selected Origin") != std::string::npos,
        "Expected explicit refusal of the mismatched Debian origin");
    require(read_file(site) == ubuntu && signature(site) == original, "Origin refusal changed the existing Ubuntu vhost");
    std::cout << "PASS Ubuntu 7178 install, reinstall and mismatch refusal preserved bytes and metadata\n";

    // Keep the original in its own filesystem so rename also works on a separate /tmp.
    const fs::path backup = site.string() + ".stage4-ci-backup";
    require(!present(backup), "Stage IV fixture backup already exists");
    fs::rename(site, backup);
    struct RestoreSite {
        fs::path backup;
        ~RestoreSite() {
            std::error_code error;
            if (fs::exists(backup, error)) {
                fs::rename(backup, site, error);
            }
        }
    } restore{backup};
    const auto failed = fixture / "failed-node";
    fs::create_directories(failed / "bin");
    fs::create_symlink(node / "bin/node", failed / "bin/node");
    write_private_file(failed / "bin/npm", "#!/bin/sh\nexit 27\n");
    fs::permissions(failed / "bin/npm", fs::perms::owner_all);
    require(install(failed, "7278") == 27 && !present(site), "npm failure did not leave the Apache site unpublished");
    std::cout << "PASS failed installation left no new Apache configuration\n";
    if (const auto status = install(node, "7278"); status != 0) {
        std::cerr << "Stage IV Debian fixture install returned " << status << '\n'
                  << read_file(fixture / "install.log");
        return status;
    }
    require(read_file(site) == read_file(example), "Debian fixture vhost differs from the checked-in site");
    verify_apache(fixture);
    std::cout << "PASS the explicit historical Debian 7278 site is valid Apache configuration\n";
    fs::rename(backup, site);
    require(read_file(site) == ubuntu && signature(site) == original && !present(enabled),
            "Rollback did not restore the Ubuntu fixture vhost");
    verify_apache(fixture);
    std::cout << "PASS rollback restored the Ubuntu 7178 vhost and left Apache activation unchanged\n";
    return 0;
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 3 || ::geteuid() != 0) {
        std::cerr << "Usage: stage4_test_install NODE24_DIRECTORY CMAKE_BUILD_DIRECTORY (run from the source checkout)\n";
        return argc == 2 && std::string_view(argv[1]) == "--help" ? 0 : 2;
    }
    if (environment("GITHUB_ACTIONS") != "true" || environment("RUNNER_ENVIRONMENT") != "github-hosted") {
        std::cerr << "Stage IV installer fixture requires a disposable GitHub-hosted runner\n";
        return 2;
    }
    int result = 1;
    return test_main([&] { result = exercise(fs::current_path(), fs::canonical(argv[1]), fs::canonical(argv[2])); }) == 0
        ? result : 1;
}
