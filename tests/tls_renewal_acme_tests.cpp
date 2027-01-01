#include "process_test_command.hpp"
#include "renewal.hpp"
#include "webadmin_bridge.hpp"

#include <iostream>
#include "tls_support.hpp"

#include <curl/curl.h>
#include <nlohmann/json.hpp>

#include <cmath>
#include <array>
#include <cstdlib>
#include <future>
#include <sstream>

#include <signal.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using namespace process_test;
namespace tls = dc24h::tls_renewal;
using Json = nlohmann::json;

constexpr auto hostname = "fixture-renewal.test";
constexpr auto ip = "127.0.0.1";
constexpr auto acme_directory = "https://localhost:14000/dir";
constexpr auto openssl = "/usr/bin/openssl";
const std::string token(64, 'd');

void isolated() {
    require(::geteuid() == 0, "The loopback ACME fixture needs root in private mount and network namespaces");
    for (const std::string name : {"net", "mnt"}) {
        require(fs::read_symlink("/proc/self/ns/" + name) != fs::read_symlink("/proc/1/ns/" + name),
                "Use a private " + name + " namespace");
    }
}

std::string checked_command(Arguments args, std::chrono::milliseconds timeout = 5s, const Arguments& environment = {}) {
    const auto result = capture(args, timeout, {}, environment);
    require(result.status == 0, args.front() + " failed: " + result.out + result.err);
    return result.out;
}

class FixtureMount {
public:
    FixtureMount(Arguments command, std::string target) : target_(std::move(target)) {
        checked_command(std::move(command));
    }
    FixtureMount(const FixtureMount&) = delete;
    FixtureMount& operator=(const FixtureMount&) = delete;
    ~FixtureMount() {
        try {
            checked_command({"/usr/bin/umount", target_});
        } catch (const std::exception& error) {
            std::cerr << "ACME fixture unmount failed: " << error.what() << '\n';
        }
    }

private:
    std::string target_;
};

#include "tls_renewal_acme_tests_https_fixture.inc"

void exercise(const fs::path& source, const std::string& executable, const char* binary, const char* pebble_binary) {
    isolated();
    checked_command({"/usr/sbin/ip", "link", "set", "lo", "up"});
    const auto links = Json::parse(checked_command({"/usr/sbin/ip", "-j", "link", "show"}));
    require(links.size() == 1 && links.at(0).at("ifname") == "lo", "ACME fixtures require a loopback-only network");
    const TestDirectory directory("dc24h-acme-fixture");
    const auto& root = directory.path;
    require(::chmod(root.c_str(), 0755) == 0, "Cannot make the isolated Apache document root accessible");
    const FixtureMount hosts({"/usr/bin/mount", "--bind", install_hosts(root).string(), "/etc/hosts"}, "/etc/hosts");
    const FixtureMount certbot_config({"/usr/bin/mount", "-t", "tmpfs", "-o", "mode=0700", "tmpfs", "/etc/letsencrypt"},
                                     "/etc/letsencrypt");

    const TlsTestCredentials certs(openssl, root);
    const auto transport = certs.authority("transport", "Pebble fixture transport authority");
    const auto acme = certs.server("acme", transport, "localhost");
    const auto pebble_config = root / "pebble.json";
    write_private_file(pebble_config, Json{{"pebble", {
        {"listenAddress", "127.0.0.1:14000"}, {"managementListenAddress", "127.0.0.1:15000"},
        {"certificate", acme.cert.string()}, {"privateKey", acme.key.string()}, {"httpPort", 80}, {"tlsPort", 5001}
    }}}.dump());
    ServiceProcess pebble({pebble_binary, "-config", pebble_config.string()},
        {"PEBBLE_VA_NOSLEEP=1", "PEBBLE_AUTHZREUSE=0", "PEBBLE_WFE_NONCEREJECT=0"});

    FixtureHost host(root);
    const auto trust = root / "pebble-issuer.pem";
    HttpsReply issuer;
    wait_for([&] {
        issuer = https("https://localhost:15000/roots/0", transport.cert);
        require(!pebble.child.poll(), "Pebble exited: " + pebble.output.errors());
        std::this_thread::sleep_for(100ms);
        return issuer.status == 200 && issuer.body.starts_with("-----BEGIN CERTIFICATE-----");
    }, 8s, "Pebble management API did not return its issuer");
    write_private_file(trust, issuer.body);
    fs::create_directory(root / "config");
    fs::create_directory(root / "state");
    require(::chmod((root / "state").c_str(), 0700) == 0, "Cannot protect renewal state");
    write_private_file(root / "config/renewal.json", Json{{"approval", tls::approval},
        {"hostname", hostname}, {"lineage", hostname}, {"ipv4", ip}}.dump());
    const auto empty_certbot_config = root / "certbot-fixture.ini";
    write_private_file(empty_certbot_config, "");
    checked_command({"/usr/bin/certbot", "certonly", "--config", empty_certbot_config.string(),
        "--config-dir", (root / "certbot").string(), "--work-dir", (root / "certbot-work").string(),
        "--logs-dir", (root / "certbot-logs").string(),
        "--agree-tos", "--register-unsafely-without-email", "--non-interactive", "--no-directory-hooks",
        "--standalone", "--preferred-challenges", "http-01", "--http-01-address", ip, "--server", acme_directory,
        "-d", hostname}, 40s, {"REQUESTS_CA_BUNDLE=" + transport.cert.string()});

    const auto force = root / "fixture-due";
    const auto certbot = root / "certbot-command";
    const auto hook = root / "hook";
    write_private_file(certbot, "#!/bin/sh\nexport REQUESTS_CA_BUNDLE=" + shell_word(transport.cert.string()) +
        "\nif test -f " + shell_word(force.string()) + "; then rm -f " + shell_word(force.string()) +
        "; set -- \"$@\" --force-renewal; fi\nexec /usr/bin/certbot \"$@\"\n");
    write_private_file(hook, "#!/bin/sh\nexec " + shell_word(executable) + ' ' + shell_word(source.string()) +
        " --deploy-hook " + shell_word(root.string()) + '\n');
    require(::chmod(certbot.c_str(), 0700) == 0 && ::chmod(hook.c_str(), 0700) == 0, "Cannot install ACME fixture commands");

    const std::string hub_service = tls::hub_service;
    const std::string apache_service = tls::apache_service;
    const auto pair = root / "config/served/current";
    const auto api = root / "api/hub.sock";
    const auto token_file = root / "api.token";
    const auto apache_site = root / "apache.conf";
    const auto apache_args = Arguments{"/usr/sbin/apache2", "-f", apache_site.string()};
    const auto configtest = [&] { checked_command(append(apache_args, {"-t"})); };
    const auto serving = [&](const char* method) {
        return dc24h::stage4::serving_tls(method, {api, token_file});
    };
    bool fail_apache = false;
    Arguments services;
    host.hub_check = [&](const tls::Configuration& config) {
        const Json expected{{"schema", 1}, {"hostname", config.hostname},
            {"certificate_chain", (pair / "fullchain.pem").string()}, {"private_key_path", (pair / "privkey.pem").string()}};
        if (serving("GET") != expected) {
            throw tls::Refused("hub_reload_unavailable");
        }
    };
    host.apache_check = configtest;
    host.reload_fixture = [&](const std::string& service) {
        services.push_back(service);
        if (service == hub_service) {
            require(serving("POST") == Json{{"status", "reloaded"}}, "Hub reload failed");
        } else {
            require(service == apache_service, "Unexpected service reload");
            checked_command(append(apache_args, {"-k", "graceful"}));
            if (std::exchange(fail_apache, false)) {
                const tls::Renewal renewal(host);
                const auto config = renewal.configuration();
                const auto candidate = renewal.current(config);
                wait_for([&] { return host.application(config, candidate, apache_service) == "applied"; },
                         8s, "Candidate Apache leaf did not become visible before rollback");
                throw std::runtime_error("fixture Apache activation fault");
            }
        }
    };

    const tls::Renewal renewal(host);
    renewal.bootstrap();
    const auto config = renewal.configuration();
    const auto current = [&] { return renewal.current(config); };
    const auto first = current();
    const auto first_fingerprint = first.fingerprint;
    const auto not_after = first.not_after;
    require(first.not_before <= tls::now() && not_after > tls::now(), "Initial ACME fixture certificate expired");
    const auto& chain = first.fullchain;
    const auto& key = first.private_key;
    const auto validate = [&](const std::string& chain_bytes, const std::string& key_bytes, const char* name, const fs::path& ca) {
        rejects_certificate([&] { (void)tls::validate_certificate(chain_bytes, key_bytes, name, ca); }, "invalid_certificate");
    };
    validate(chain, read_file(acme.key), hostname, trust);
    validate(chain, key, "wrong.test", trust);
    validate(chain, key, hostname, transport.cert);
    validate("not PEM", key, hostname, trust);

    const auto adcs_port = host.adcs_port;
    const auto web_port = host.web_port;
    fs::create_directory(api.parent_path());
    require(::chmod(api.parent_path().c_str(), 0700) == 0, "Cannot protect hub API directory");
    write_private_file(token_file, token + '\n');
    const auto ini = root / "hub.ini";
    write_private_file(ini, std::string("[network]\nlisten=none\nadcs_listen=") + ip + ':' + std::to_string(adcs_port) +
        "\nidle_timeout=110\nmax_connections=8\n[tls]\ncertificate=" + (pair / "fullchain.pem").string() +
        "\nprivate_key=" + (pair / "privkey.pem").string() + "\n[database]\nenabled=off\n[authentication]\nenabled=off\n"
        "[api]\nenabled=on\nsocket=" + api.string() + "\ntoken_file=" + token_file.string() + '\n');
    ServiceProcess hub({binary, "--config", ini.string()},
        {std::string("DC24H_TLS_RELOAD_HOSTNAME=") + hostname, "SSL_CERT_FILE=" + trust.string()});
    wait_for([&] {
        require(!hub.child.poll(), "Hub exited: " + hub.output.errors());
        const auto log = hub.output.errors();
        return log.find("ADCS listening on 127.0.0.1:" + std::to_string(adcs_port)) != log.npos &&
               log.find("Local API listening") != log.npos;
    }, 8s, "Isolated ADCS hub did not become ready");
    fs::create_directory(root / "html");
    write_private_file(root / "html/index.html", "Isolated WebAdmin TLS\n");
    require(::chmod((root / "html/index.html").c_str(), 0644) == 0, "Cannot make Apache fixture document readable");
    write_private_file(apache_site, apache_config(root, web_port, pair));
    ServiceProcess apache(append(apache_args, {"-DFOREGROUND"}));
    const auto applied = [&](const tls::Certificate& certificate, const std::string& service) {
        return host.application(config, certificate, service) == "applied";
    };
    wait_for([&] {
        require(!apache.child.poll(), "Apache exited: " + apache.output.errors());
        return applied(first, apache_service);
    }, 8s, "Apache did not serve its initial ACME leaf");

    const auto control = [&](std::string_view input, bool allow = true) { return controller(renewal, input, allow); };
    require(control("enable 42\n", false).is_null(), "Unauthorized controller request was accepted");
    for (const auto* input : {"enable 42\nreload apache2\n", "restart apache2\n", "enable 9999999999999999999\n"}) {
        require(control(input).is_null(), "Unexpected private controller command accepted");
    }
    const fs::path cli = "/etc/letsencrypt/cli.ini";
    write_private_file(cli, "pre-hook = /usr/bin/true\n");
    require(control("check 42\n").at("request_error") == "unsupported_acme", "Unsafe Certbot CLI file was accepted");
    fs::remove(cli);
    host.competing = true;
    const auto rejected = control("enable 42\n");
    require(rejected.at("enabled") == false && rejected.at("request_error") == "competing_scheduler",
            "A competing Certbot timer was accepted");
    host.competing = false;
    const auto enabled = control("enable 42\n");
    require(enabled.at("ready") == true && enabled.at("enabled") == true && enabled.at("hub") == "applied" &&
            enabled.at("apache") == "applied" && enabled.at("next_check").is_number_integer() &&
            enabled.at("certificate").at("not_after") == not_after &&
            enabled.at("days_remaining") == static_cast<long long>(std::ceil(static_cast<double>(not_after - tls::now()) / 86400)),
            "Incorrect initial renewal readiness: " + enabled.dump());
    require(control("enable 42\n").at("enabled") == true && host.toggles == 1, "Enabling renewal was not idempotent");
    {
        const Fd lock(::open((root / "state/operation.lock").c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW));
        require(lock.get() >= 0 && ::flock(lock.get(), LOCK_EX | LOCK_NB) == 0, "Cannot lock fixture renewal");
        require(control("disable 42\n").at("request_error") == "busy", "Controller ignored the renewal lock");
    }
    require(control("status 42\n").at("enabled") == true, "Failed lock attempt changed the renewal schedule");

    write_private_file(force, "");
    fail_apache = true;
    const auto status = [&] { return renewal.status(); };
    rejects_certificate([&] { renewal.run(); }, "activation_failed");
    const auto rollback = status();
    const Arguments failed_sequence{hub_service, apache_service, hub_service, apache_service};
    require(rollback.at("hub") == "applied" && rollback.at("apache") == "applied" &&
            rollback.at("renewal_error") == "activation_failed" && rollback.at("last_renewal").is_null() &&
            current().fingerprint == first_fingerprint && services == failed_sequence &&
            applied(first, hub_service) && applied(first, apache_service), "Failed activation did not restore both services");

    {
        const auto scheduled = [&] { renewal.run(); };
        auto first_check = std::async(std::launch::async, scheduled);
        auto second_check = std::async(std::launch::async, scheduled);
        first_check.get();
        second_check.get();
    }
    const auto final = current();
    require(final.fingerprint != first_fingerprint &&
            services == append(failed_sequence, {hub_service, apache_service}) &&
            fs::canonical(pair) == pair.parent_path() / final.bundle() &&
            fs::is_directory(pair.parent_path() / first.bundle()) &&
            !status().at("last_renewal").is_null() && applied(final, hub_service) && applied(final, apache_service) &&
            !hub.child.poll() && !apache.child.poll() && !pebble.child.poll(), "Scheduled checks did not rotate both live services once");
    const auto page = https(std::string("https://") + hostname + ':' + std::to_string(web_port) + "/index.html", trust);
    require(page.status == 200 && page.body == "Isolated WebAdmin TLS\n", "Verified Apache HTTPS response failed");

    require(control("disable 42\n").at("enabled") == false && control("disable 42\n").at("enabled") == false &&
            host.toggles == 2, "Disabling renewal was not idempotent");
    const auto before = status().at("last_attempt");
    renewal.run();
    require(status().at("last_attempt") == before && applied(final, hub_service) && applied(final, apache_service),
            "Disabled renewal changed active state");
    const auto audit_text = read_file(root / "state/audit.jsonl");
    std::istringstream audit(audit_text);
    Arguments outcomes;
    bool recorded_actor = false;
    for (std::string line; std::getline(audit, line);) {
        const auto entry = Json::parse(line);
        if (entry.at("action") == "renew") {
            outcomes.push_back(entry.at("outcome").get<std::string>());
        }
        recorded_actor |= entry.at("action") == "enable" && entry.at("actor_id") == 42;
    }
    require(outcomes == Arguments{"started", "failed", "started", "succeeded", "started", "not_due"} && recorded_actor,
            "Incomplete renewal audit trail");
    excludes(audit_text, "PRIVATE KEY");
    require((fs::status(pair / "privkey.pem").permissions() & fs::perms::mask) ==
            (fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read), "Renewed private key mode is too broad");
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 4) {
        std::cerr << "Expected source directory, hub binary and Pebble binary\n";
        return 2;
    }
    ::signal(SIGPIPE, SIG_IGN);
    try {
        if (std::string_view(argv[2]) == "--deploy-hook") {
            deploy_hook(argv[3]);
        } else {
            exercise(fs::canonical(argv[1]), fs::canonical("/proc/self/exe").string(), argv[2], argv[3]);
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
