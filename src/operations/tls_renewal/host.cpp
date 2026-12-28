#include "files.hpp"

#include "../command.hpp"
#include "../private_files.hpp"
#include "dc24h/storage/file.hpp"

#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <pwd.h>
#include <regex>
#include <set>
#include <sstream>
#include <sys/socket.h>
#include <unistd.h>

namespace dc24h::tls_renewal {
namespace {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using storage::FileDescriptor;

constexpr auto hub_user = "dc24h-stage3";

std::string execute(Arguments arguments, std::chrono::seconds timeout = 3s, bool capture = false,
                    Arguments extra = {}) {
    Arguments environment{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "TZ=UTC",
                          "HOME=/nonexistent", "XDG_CONFIG_HOME=/nonexistent"};
    environment.insert(environment.end(), extra.begin(), extra.end());
    auto result = operations::command(std::move(arguments), {timeout, capture, std::move(environment)});
    if (!result) {
        throw std::runtime_error("TLS host command failed");
    }
    return std::move(*result);
}

std::string value(const Properties& fields, const std::string& key) {
    const auto item = fields.find(key);
    return item != fields.end() ? item->second : std::string{};
}

std::regex::string_type literal(const std::string& text) {
    static const std::regex specials(R"([.^$|()\[\]{}*+?\\])");
    return std::regex_replace(text, specials, R"(\$&)");
}

bool verified_reload(const Properties& service, const std::string& expected) {
    const auto script = value(service, "ExecReload");
    const auto start = script.find("argv[]=");
    return value(service, "ActiveState") == "active" && value(service, "CanReload") == "yes" &&
        start != script.npos && script.find("argv[]=", start + 1) == script.npos &&
        script.find("ignore_errors=yes") == script.npos && std::regex_search(script, std::regex(expected));
}

std::set<std::string> addresses(const std::string& output) {
    std::istringstream stream(output);
    std::set<std::string> result;
    for (std::string line, ip; std::getline(stream, line);) {
        std::istringstream fields(line);
        if (fields >> ip) {
            result.insert(ip);
        }
    }
    return result;
}

sockaddr_in endpoint(const std::string& address, unsigned port) {
    sockaddr_in result{};
    result.sin_family = AF_INET;
    result.sin_port = htons(static_cast<std::uint16_t>(port));
    if (::inet_pton(AF_INET, address.c_str(), &result.sin_addr) != 1) {
        throw std::runtime_error("Invalid TLS address");
    }
    return result;
}

bool ready(const FileDescriptor& socket, short events, Clock::time_point deadline) {
    pollfd setting{socket.get(), events, 0};
    for (;;) {
        const auto wait = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
        if (wait <= 0ms) {
            return false;
        }
        const auto result = ::poll(&setting, 1, static_cast<int>(wait.count()));
        if (result >= 0 || errno != EINTR) {
            return result > 0 && (setting.revents & events);
        }
    }
}
} // namespace

std::pair<uid_t, gid_t> Host::hub_identity() const {
    const auto* entry = ::getpwnam(hub_user);
    if (!entry || !entry->pw_uid || !entry->pw_gid) {
        throw Refused("invalid_config");
    }
    return {entry->pw_uid, entry->pw_gid};
}

std::string Host::systemctl(Arguments args, bool capture, std::chrono::seconds timeout) const {
    args.insert(args.begin(), {"/usr/bin/systemctl", "--system", "--no-ask-password"});
    return execute(std::move(args), timeout, capture);
}

Properties Host::show(const std::string& unit, const Arguments& properties) const {
    Arguments args{"show"};
    for (const auto& key : properties) {
        args.push_back("--property=" + key);
    }
    args.push_back(unit);
    Properties result;
    std::istringstream output(systemctl(std::move(args), true));
    for (std::string line; std::getline(output, line);) {
        if (const auto equal = line.find('='); equal != line.npos) {
            result.emplace(line.substr(0, equal), line.substr(equal + 1));
        }
    }
    return result;
}

void Host::check_network(const Configuration& config) const {
    try {
        const std::set<std::string> approved{config.ipv4};
        if (addresses(execute({"/usr/bin/getent", "ahosts", config.hostname}, 2s, true)) != approved ||
            addresses(execute({"/usr/bin/getent", "hosts", config.hostname}, 2s, true)) != approved) {
            throw Refused("dns_mismatch");
        }
    } catch (const std::exception&) {
        throw Refused("dns_mismatch");
    }
    const FileDescriptor listener(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    const auto address = endpoint(config.ipv4, http_port);
    const int enabled = 1;
    if (!listener || ::setsockopt(listener.get(), SOL_SOCKET, SO_REUSEADDR, &enabled, sizeof(enabled)) != 0 ||
        ::bind(listener.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        throw Refused("http01_unavailable");
    }
}

void Host::check_hub(const Configuration& config) const {
    try {
        const auto unit = show(hub_service, {"ActiveState", "CanReload", "ExecReload", "Environment"});
        const std::string reload = "argv[]=/usr/bin/setpriv --reuid=dc24h-stage3 --regid=dc24h-stage3 --clear-groups "
            "--no-new-privs --bounding-set=-all --inh-caps=-all --ambient-caps=-all -- " + std::string(bridge) + " tls-reload ;";
        if (!verified_reload(unit, literal(reload))) {
            throw Refused("hub_reload_unavailable");
        }
        Arguments environment{"DC24H_TLS_RELOAD_HOSTNAME=" + config.hostname};
        static const std::regex home(R"((?:^| )DC24H_HUB_HOME=(/[a-zA-Z0-9._/-]+)(?= |$))");
        std::smatch match;
        const auto settings = value(unit, "Environment");
        if (std::regex_search(settings, match, home)) {
            environment.push_back("DC24H_HUB_HOME=" + match[1].str());
        }
        execute({"/usr/bin/setpriv", "--no-new-privs", "--reuid", hub_user, "--regid", hub_user, "--clear-groups",
                 bridge, "tls-probe"}, 3s, false, std::move(environment));
    } catch (const std::exception&) {
        throw Refused("hub_reload_unavailable");
    }
}

void Host::check_apache(const Configuration& config) const {
    try {
        const auto unit = show(apache_service, {"ActiveState", "CanReload", "ExecReload"});
        if (!verified_reload(unit, R"(argv\[\]=/usr/sbin/apache(?:2)?ctl graceful ;)")) {
            throw Refused("apache_reload_unavailable");
        }
        const auto site = fs::canonical(apache_site);
        root_directory(site.parent_path());
        if (site.parent_path() != "/etc/apache2/sites-available") {
            throw Refused("apache_reload_unavailable");
        }
        const auto content = read_file(site, 32768);
        for (const auto& [directive, file] : {std::pair{"SSLCertificateFile", "fullchain.pem"},
                                              std::pair{"SSLCertificateKeyFile", "privkey.pem"}}) {
            const std::regex setting(std::string("^[ \\t]*") + directive + R"([ \t]+(\S+)[ \t\r]*$)",
                                     std::regex::icase | std::regex::multiline);
            auto first = std::sregex_iterator(content.begin(), content.end(), setting);
            const auto end = std::sregex_iterator();
            if (first == end || (*first)[1] != "\"" + (served() / "current" / file).string() + "\"" || ++first != end) {
                throw Refused("apache_reload_unavailable");
            }
        }
        const auto output = execute({"/usr/sbin/apache2ctl", "-t", "-D", "DUMP_VHOSTS"}, 3s, true);
        const std::regex expected(':' + std::to_string(web_port) + "\\s+" + literal(config.hostname) +
                                  "\\s+\\(" + literal(apache_site.string()) + ':');
        if (!std::regex_search(output, expected)) {
            throw Refused("apache_reload_unavailable");
        }
    } catch (const std::exception&) {
        throw Refused("apache_reload_unavailable");
    }
}

void Host::configtest() const { (void)execute({"/usr/sbin/apache2ctl", "configtest"}, 5s); }

void Host::reload(const std::string& service) const { (void)systemctl({"reload", service}, false, 12s); }

std::string Host::application(const Configuration& config, const Certificate& certificate, std::string_view service) const {
    try {
        const auto address = endpoint(service == hub_service ? config.ipv4 : "127.0.0.1",
                                      service == hub_service ? adcs_port : web_port);
        const FileDescriptor socket(::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
        const auto deadline = Clock::now() + 1500ms;
        if (!socket) {
            return "unavailable";
        }
        if (::connect(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
            int error = 0;
            socklen_t length = sizeof(error);
            if (errno != EINPROGRESS || !ready(socket, POLLOUT, deadline) ||
                ::getsockopt(socket.get(), SOL_SOCKET, SO_ERROR, &error, &length) != 0 || error) {
                return "unavailable";
            }
        }
        const std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
        if (!context || SSL_CTX_set_min_proto_version(context.get(), TLS1_2_VERSION) != 1 ||
            SSL_CTX_load_verify_locations(context.get(), trust_file.c_str(), nullptr) != 1) {
            return "unavailable";
        }
        SSL_CTX_set_verify(context.get(), SSL_VERIFY_PEER, nullptr);
        const std::unique_ptr<SSL, decltype(&SSL_free)> peer(SSL_new(context.get()), SSL_free);
        if (!peer || SSL_set_fd(peer.get(), socket.get()) != 1 ||
            SSL_set_tlsext_host_name(peer.get(), config.hostname.c_str()) != 1 ||
            SSL_set1_host(peer.get(), config.hostname.c_str()) != 1) {
            return "unavailable";
        }
        SSL_set_hostflags(peer.get(), X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_WILDCARDS);
        for (;;) {
            const auto result = SSL_connect(peer.get());
            if (result == 1) {
                return fingerprint(SSL_get0_peer_certificate(peer.get())) == certificate.fingerprint ? "applied" : "mismatch";
            }
            const auto error = SSL_get_error(peer.get(), result);
            if ((error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) ||
                !ready(socket, error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, deadline)) {
                return "unavailable";
            }
        }
    } catch (const std::exception&) {
        return "unavailable";
    }
}

void Host::renew(const Configuration& config, const std::string& nonce) const {
    root_directory(state_dir);
    const auto command_config = state_dir / "certbot-cli.ini";
    // Older Certbot versions require --config to name a regular file.
    operations::replace_private_file(command_config, {});
    execute({certbot, "renew", "--cert-name", config.lineage, "--config", command_config,
        "--config-dir", letsencrypt, "--work-dir", certbot_work, "--logs-dir", certbot_logs,
        "--no-random-sleep-on-renew", "--server", acme_directory,
        "--standalone", "--preferred-challenges", "http-01", "--http-01-address", config.ipv4, "--http-01-port",
        std::to_string(http_port), "--non-interactive", "--no-directory-hooks", "--deploy-hook", hook},
        480s, false, {"DC24H_TLS_HOOK_NONCE=" + nonce});
}

} // namespace dc24h::tls_renewal
