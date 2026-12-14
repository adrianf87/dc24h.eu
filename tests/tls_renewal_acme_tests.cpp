#include "script_test_support.hpp"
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
using namespace script_test;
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

class ServiceProcess {
public:
    ServiceProcess(Arguments args, const Arguments& environment = {})
        : child(std::move(args), output.in.get(), output.out.get(), output.err.get(), environment, true) {}

    ~ServiceProcess() {
        try {
            if (!child.poll()) {
                const auto group = -child.pid();
                ::kill(group, SIGTERM);
                try {
                    child.wait(4s, "Stopping isolated TLS service");
                } catch (const ChildTimeout&) {
                    ::kill(group, SIGKILL);
                    child.wait(3s, "Killing isolated TLS service");
                }
            }
        } catch (const std::exception& error) {
            std::cerr << "ACME fixture process cleanup failed: " << error.what() << '\n';
        }
    }

    const CommandStreams output;
    Child child;
};

struct HttpsReply {
    long status = 0;
    std::string body;
};

HttpsReply https(const std::string& url, const fs::path& trust) {
    const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
    require(handle != nullptr, "Cannot create HTTPS fixture client");
    HttpsReply result;
    const auto write = +[](char* data, std::size_t size, std::size_t count, void* context) -> std::size_t {
        auto& body = *static_cast<std::string*>(context);
        const auto length = size * count;
        if (length > 8192 - body.size()) {
            return 0;
        }
        try {
            body.append(data, length);
        } catch (...) {
            return 0;
        }
        return length;
    };
    curl_easy_setopt(handle.get(), CURLOPT_URL, url.c_str());
    curl_easy_setopt(handle.get(), CURLOPT_CAINFO, trust.c_str());
    curl_easy_setopt(handle.get(), CURLOPT_NOPROXY, "*");
    curl_easy_setopt(handle.get(), CURLOPT_TIMEOUT_MS, 2000L);
    curl_easy_setopt(handle.get(), CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
    curl_easy_setopt(handle.get(), CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(handle.get(), CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(handle.get(), CURLOPT_WRITEFUNCTION, write);
    curl_easy_setopt(handle.get(), CURLOPT_WRITEDATA, &result.body);
    const auto sent = curl_easy_perform(handle.get());
    if (sent != CURLE_OK) {
        return {};
    }
    require(curl_easy_getinfo(handle.get(), CURLINFO_RESPONSE_CODE, &result.status) == CURLE_OK,
            "Cannot read HTTPS response status");
    return result;
}

std::string shell_word(std::string_view value) {
    std::string quoted = "'";
    for (const auto character : value) {
        quoted += character == '\'' ? "'\\''" : std::string(1, character);
    }
    return quoted + '\'';
}

fs::path install_hosts(const fs::path& root) {
    const auto hosts = root / "hosts";
    write_private_file(hosts, std::string("127.0.0.1 localhost ") + hostname + '\n');
    return hosts;
}

Object fixture_host(const Object& tls, const fs::path& root) {
    const auto host = call(tls.attr("Host"));
    for (const auto& [key, file] : std::array{
        std::pair{"config_dir", "config"}, std::pair{"state_dir", "state"}, std::pair{"letsencrypt", "certbot"},
        std::pair{"certbot_work", "certbot-work"}, std::pair{"certbot_logs", "certbot-logs"},
        std::pair{"trust_file", "pebble-issuer.pem"}, std::pair{"apache_site", "apache.conf"}}) {
        host.set_attr(key, path(root / file));
    }
    host.set_attr("acme_directory", acme_directory);
    host.set_attr("certbot", (root / "certbot-command").string());
    host.set_attr("hook", (root / "hook").string());
    return host;
}

const char* required_env(const char* key) {
    const auto* value = std::getenv(key);
    require(value && *value, "Missing ACME deploy hook parameter");
    return value;
}

void deploy_hook(const fs::path& root) {
    isolated();
    const auto tls = module("tls_renewal");
    const auto renewal = call(tls.attr("Renewal"), {fixture_host(tls, root)});
    call(renewal.attr("hook"), {required_env("DC24H_TLS_HOOK_NONCE"), required_env("RENEWED_LINEAGE")});
}

std::string apache_config(const fs::path& root, unsigned port, const fs::path& pair) {
    const auto endpoint = std::string(ip) + ':' + std::to_string(port);
    std::ostringstream data;
    data << "ServerRoot " << root << "\nServerName " << hostname << "\nDefaultRuntimeDir " << root
         << "\nPidFile " << root / "apache.pid" << "\nErrorLog " << root / "apache-error.log"
         << "\nListen " << endpoint << R"(
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule ssl_module /usr/lib/apache2/modules/mod_ssl.so
User nobody
Group nogroup
)" << "<VirtualHost " << endpoint << ">\nServerName " << hostname << "\nDocumentRoot " << root / "html"
         << "\n<Directory " << root / "html" << ">\nRequire all granted\n</Directory>\nSSLEngine on\n"
         << "SSLCertificateFile " << pair / "fullchain.pem" << "\nSSLCertificateKeyFile " << pair / "privkey.pem"
         << "\n</VirtualHost>\n";
    return data.str();
}

Json controller(const Object& serve, const Object& renewal, std::string_view input, bool allow = true) {
    int pair[2]{-1, -1};
    require(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0, "Cannot open controller socket pair");
    const Fd client(pair[0]), server(pair[1]);
    send_all(client.get(), input);
    require(::shutdown(client.get(), SHUT_WR) == 0, "Cannot close controller request");
    const auto socket = call(module("socket").attr("fromfd"), {server.get(), AF_UNIX, SOCK_STREAM});
    call(serve, {socket, renewal, callback([allow](const Object&, const Object&) { return Object(allow); })});
    call(socket.attr("close"));
    require(::shutdown(server.get(), SHUT_WR) == 0, "Cannot complete controller response");
    std::string data;
    for (std::array<char, 2048> buffer{};;) {
        const auto size = ::recv(client.get(), buffer.data(), buffer.size(), 0);
        require(size >= 0, "Cannot read controller response");
        if (size == 0) {
            break;
        }
        data.append(buffer.data(), static_cast<std::size_t>(size));
    }
    return data.empty() ? Json(nullptr) : Json::parse(data);
}

Json json_value(const Object& value) {
    return Json::parse(call(module("json").attr("dumps"), {value}).str());
}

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

    const auto tls = module("tls_renewal");
    const auto host = fixture_host(tls, root);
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
    write_private_file(root / "config/renewal.json", Json{{"approval", tls.attr("APPROVAL").str()},
        {"hostname", hostname}, {"lineage", hostname}, {"ipv4", ip}}.dump());
    checked_command({"/usr/bin/certbot", "certonly", "--config", "/dev/null", "--config-dir", (root / "certbot").string(),
        "--work-dir", (root / "certbot-work").string(), "--logs-dir", (root / "certbot-logs").string(),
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

    auto host_type = Object::borrow(reinterpret_cast<PyObject*>(Py_TYPE(host.get())));
    const Patch identity(host_type, "hub_identity", tuple({0, 0}));
    const auto timer = tls.attr("TIMER").str();
    const auto hub_service = tls.attr("HUB").str();
    const auto apache_service = tls.attr("APACHE").str();
    const auto pair = root / "config/served/current";
    const auto api = root / "api/hub.sock";
    const auto token_file = root / "api.token";
    const auto apache_site = root / "apache.conf";
    const auto apache_args = Arguments{"/usr/sbin/apache2", "-f", apache_site.string()};
    const auto configtest = [&] { checked_command(append(apache_args, {"-t"})); };
    const auto bridge = module("stage4_webadmin_bridge");
    const auto serving = [&](const char* method) {
        return json_value(call(bridge.attr("serving_tls"), {method, path(api), path(token_file)}));
    };
    bool active = false;
    bool competing = false;
    bool fail_apache = false;
    unsigned toggles = 0;
    Arguments services;
    host.set_attr("systemctl", callback([&](const Object& args, const Object&) {
        const auto values = args.sequence();
        const auto action = values.at(0).str();
        require((action == "enable" || action == "disable") && values.at(1).str() == "--now" &&
                values.at(2).str() == timer, "Unexpected systemctl request from renewal policy");
        active = action == "enable";
        ++toggles;
        return none();
    }));
    host.set_attr("show", callback([&](const Object& args, const Object&) {
        const auto unit = args.sequence().front().str();
        if (unit == timer) {
            return dict({{"LoadState", "loaded"}, {"ActiveState", active ? "active" : "inactive"},
                {"UnitFileState", active ? "enabled" : "disabled"}, {"NextElapseUSecRealtime", "Tue 2026-12-15 03:01:00 UTC"}});
        }
        require(unit == "certbot.timer" || unit == "snap.certbot.renew.timer", "Unexpected competing timer");
        return dict({{"ActiveState", competing ? "active" : "inactive"}, {"UnitFileState", "disabled"}});
    }));
    host.set_attr("check_hub", callback([&](const Object& args, const Object&) {
        const auto config = args.sequence().front();
        const Json expected{{"schema", 1}, {"hostname", config.attr("hostname").str()},
            {"certificate_chain", (pair / "fullchain.pem").string()}, {"private_key_path", (pair / "privkey.pem").string()}};
        if (serving("GET") != expected) {
            PyErr_SetString(tls.attr("Refused").get(), "hub_reload_unavailable");
            return none();
        }
        return none();
    }));
    const auto check_apache = callback([&](const Object&, const Object&) {
        try {
            configtest();
        } catch (const std::exception& error) {
            PyErr_SetString(PyExc_OSError, error.what());
        }
        return none();
    });
    host.set_attr("check_apache", check_apache);
    host.set_attr("configtest", check_apache);
    host.set_attr("reload", callback([&](const Object& args, const Object&) {
        const auto service = args.sequence().front().str();
        services.push_back(service);
        if (service == hub_service) {
            require(serving("POST") == Json{{"status", "reloaded"}}, "Hub reload failed");
        } else {
            require(service == apache_service, "Unexpected service reload");
            checked_command(append(apache_args, {"-k", "graceful"}));
            if (std::exchange(fail_apache, false)) {
                const auto renewal = call(tls.attr("Renewal"), {host});
                const auto config = call(renewal.attr("configuration"));
                const auto candidate = call(renewal.attr("current"), {config});
                wait_for([&] { return call(host.attr("application"), {config, candidate, apache_service}).str() == "applied"; },
                         8s, "Candidate Apache leaf did not become visible before rollback");
                PyErr_SetString(PyExc_OSError, "fixture Apache activation fault");
            }
        }
        return none();
    }));

    const auto renewal = call(tls.attr("Renewal"), {host});
    call(renewal.attr("bootstrap"));
    const auto config = call(renewal.attr("configuration"));
    const auto current = [&] { return call(renewal.attr("current"), {config}); };
    const auto first = current();
    const auto first_fingerprint = first.attr("fingerprint").str();
    const auto not_after = integer(first.attr("not_after"));
    const auto now = [&] { return integer(call(tls.attr("now"))); };
    require(integer(first.attr("not_before")) <= now() && not_after > now(), "Initial ACME fixture certificate expired");
    const auto validate = tls.attr("validate_certificate");
    const auto chain = first.attr("fullchain");
    const auto key = first.attr("private_key");
    rejects_with([&] { call(validate, {chain, bytes(read_file(acme.key)), hostname, path(trust)}); }, "invalid_certificate");
    rejects_with([&] { call(validate, {chain, key, "wrong.test", path(trust)}); }, "invalid_certificate");
    rejects_with([&] { call(validate, {chain, key, hostname, path(transport.cert)}); }, "invalid_certificate");
    rejects_with([&] { call(validate, {bytes("not PEM"), key, hostname, path(trust)}); }, "invalid_certificate");

    const auto adcs_port = integer(host.attr("adcs_port"));
    const auto web_port = static_cast<unsigned>(integer(host.attr("web_port")));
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
    const auto applied = [&](const Object& certificate, const std::string& service) {
        return call(host.attr("application"), {config, certificate, service}).str() == "applied";
    };
    wait_for([&] {
        require(!apache.child.poll(), "Apache exited: " + apache.output.errors());
        return applied(first, apache_service);
    }, 8s, "Apache did not serve its initial ACME leaf");

    const auto serve = tls.attr("serve");
    const auto control = [&](std::string_view input, bool allow = true) { return controller(serve, renewal, input, allow); };
    require(control("enable 42\n", false).is_null(), "Unauthorized controller request was accepted");
    for (const auto* input : {"enable 42\nreload apache2\n", "restart apache2\n", "enable 9999999999999999999\n"}) {
        require(control(input).is_null(), "Unexpected private controller command accepted");
    }
    const fs::path cli = "/etc/letsencrypt/cli.ini";
    write_private_file(cli, "pre-hook = /usr/bin/true\n");
    require(control("check 42\n").at("request_error") == "unsupported_acme", "Unsafe Certbot CLI file was accepted");
    fs::remove(cli);
    competing = true;
    const auto rejected = control("enable 42\n");
    require(rejected.at("enabled") == false && rejected.at("request_error") == "competing_scheduler",
            "A competing Certbot timer was accepted");
    competing = false;
    const auto enabled = control("enable 42\n");
    require(enabled.at("ready") == true && enabled.at("enabled") == true && enabled.at("hub") == "applied" &&
            enabled.at("apache") == "applied" && enabled.at("next_check").is_number_integer() &&
            enabled.at("certificate").at("not_after") == not_after &&
            enabled.at("days_remaining") == static_cast<long long>(std::ceil(static_cast<double>(not_after - now()) / 86400)),
            "Incorrect initial renewal readiness: " + enabled.dump());
    require(control("enable 42\n").at("enabled") == true && toggles == 1, "Enabling renewal was not idempotent");
    {
        const Fd lock(::open((root / "state/operation.lock").c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW));
        require(lock.get() >= 0 && ::flock(lock.get(), LOCK_EX | LOCK_NB) == 0, "Cannot lock fixture renewal");
        require(control("disable 42\n").at("request_error") == "busy", "Controller ignored the renewal lock");
    }
    require(control("status 42\n").at("enabled") == true, "Failed lock attempt changed the renewal schedule");

    write_private_file(force, "");
    fail_apache = true;
    const auto run = renewal.attr("run");
    const auto status = [&] { return json_value(call(renewal.attr("status"))); };
    rejects_with([&] { call(run); }, "activation_failed");
    const auto rollback = status();
    const Arguments failed_sequence{hub_service, apache_service, hub_service, apache_service};
    require(rollback.at("hub") == "applied" && rollback.at("apache") == "applied" &&
            rollback.at("renewal_error") == "activation_failed" && rollback.at("last_renewal").is_null() &&
            current().attr("fingerprint").str() == first_fingerprint && services == failed_sequence &&
            applied(first, hub_service) && applied(first, apache_service), "Failed activation did not restore both services");

    {
        const ReleasedGil release;
        const auto scheduled = [&] {
            const AcquiredGil gil;
            call(run);
        };
        auto first_check = std::async(std::launch::async, scheduled);
        auto second_check = std::async(std::launch::async, scheduled);
        first_check.get();
        second_check.get();
    }
    const auto final = current();
    require(final.attr("fingerprint").str() != first_fingerprint &&
            services == append(failed_sequence, {hub_service, apache_service}) &&
            fs::canonical(pair) == pair.parent_path() / final.attr("bundle").str() &&
            fs::is_directory(pair.parent_path() / first.attr("bundle").str()) &&
            !status().at("last_renewal").is_null() && applied(final, hub_service) && applied(final, apache_service) &&
            !hub.child.poll() && !apache.child.poll() && !pebble.child.poll(), "Scheduled checks did not rotate both live services once");
    const auto page = https(std::string("https://") + hostname + ':' + std::to_string(web_port) + "/index.html", trust);
    require(page.status == 200 && page.body == "Isolated WebAdmin TLS\n", "Verified Apache HTTPS response failed");

    require(control("disable 42\n").at("enabled") == false && control("disable 42\n").at("enabled") == false &&
            toggles == 2, "Disabling renewal was not idempotent");
    const auto before = status().at("last_attempt");
    call(run);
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
    if (std::string_view(argv[2]) == "--deploy-hook") {
        return run_installer_tests(2, argv, [&](const fs::path&, const char*) { deploy_hook(argv[3]); });
    }
    return run_installer_tests(2, argv, [&](const fs::path& root, const char*) {
        exercise(fs::canonical(root), fs::canonical("/proc/self/exe").string(), argv[2], argv[3]);
    });
}
