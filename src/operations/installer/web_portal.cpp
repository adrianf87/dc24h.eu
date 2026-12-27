#include "web_portal.hpp"

#include "install_settings.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <iostream>
#include <poll.h>
#include <regex>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>

namespace dc24h::installer {
namespace {
using storage::FileDescriptor;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

constexpr auto site_name = "dc24h-web-install";
constexpr std::string_view site_header = "# Temporary dc24h browser installer\n";
const fs::path site_path = apache_site.parent_path() / (std::string(site_name) + ".conf");
const fs::path site_link = apache_enabled.parent_path() / site_path.filename();

bool clear_expired_setup() {
    const auto previous = read_owned(site_path, 0644);
    const auto enabled = exists_entry(site_link);
    if (!previous && !enabled) {
        return false;
    }
    static const std::regex proxy(R"rx(ProxyPass "/" "unix:(/run/dc24h-setup-[a-zA-Z0-9_-]+/setup\.sock)\|http://localhost/")rx");
    std::smatch parsed;
    require(previous && previous->starts_with(site_header) && std::regex_search(*previous, parsed, proxy),
            "Istniejąca konfiguracja portalu Apache wymaga sprawdzenia");
    const auto value = parsed.str(1);
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    require(value.size() < sizeof(address.sun_path), "Nieprawidłowa ścieżka portalu Apache");
    std::ranges::copy(value, address.sun_path);
    const FileDescriptor probe(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    require(probe && ::connect(probe.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) < 0 &&
            (errno == ECONNREFUSED || errno == ENOENT), "Kreator Apache już działa");
    if (enabled) {
        require(fs::is_symlink(site_link) && fs::canonical(site_link) == site_path,
                "Nieoczekiwane dowiązanie konfiguracji Apache");
        run({"a2dissite", site_name});
    }
    fs::remove(site_path);
    return enabled;
}

} // namespace

EndpointCertificate check_web_certificate(const EndpointCertificate& certificate, const std::string& domain) {
    try {
        verify_certificate(certificate, domain, true);
    } catch (const std::exception&) {
        throw upgrade::Error("Certyfikat dla domeny " + domain + " musi zawierać domenę w DNS SAN i pasować do klucza");
    }
    return certificate;
}

EndpointCertificate certificate_from(const fs::path& directory, const std::string& domain, const std::string& mode) {
    require(tls_path_syntax(directory.native()) &&
            std::ranges::none_of(directory, [](const fs::path& part) { return part == ".."; }),
            "Podaj katalog certyfikatu jako ścieżkę bezwzględną");
    auto path = directory;
    if (mode == "letsencrypt") {
        try {
            path = CertificateStore({}).lineage_path(directory.native());
        } catch (const CertificateError&) {
            throw upgrade::Error("Wybierz katalog Certbota w /etc/letsencrypt/live");
        }
    }
    auto chain = path / "fullchain.pem";
    if (mode == "custom" && !fs::is_regular_file(chain)) {
        chain = path / "cert.pem";
    }
    const auto key = path / "privkey.pem";
    require(fs::is_regular_file(chain) && fs::is_regular_file(key), "W katalogu musi być certyfikat PEM i privkey.pem");
    return check_web_certificate({chain, key, mode == "letsencrypt"}, domain);
}

WebSetupSettings web_terminal_settings() {
    const auto valid_choice = [](std::string_view value) { return value == "1" || value == "2"; };
    WebSetupSettings web;
    web.scheme = ask("Protokół WebAdmin\n1. HTTPS\n2. HTTP", valid_choice, "1") == "1" ? "https" : "http";
    web.domain = lowercase(ask("Domena WebAdmin", dns_name));
    if (web.scheme == "https") {
        web.certificate_mode = ask("Certyfikat HTTPS\n1. Własny (w tym self-signed)\n2. Let's Encrypt", valid_choice) == "1"
            ? "custom" : "letsencrypt";
        const auto fallback = web.certificate_mode == "letsencrypt"
            ? std::optional((fs::path(certbot_live) / web.domain).string()) : std::nullopt;
        web.certificate = certificate_from(ask("Katalog certyfikatu i klucza", tls_path_syntax, fallback),
                                           web.domain, web.certificate_mode);
    }
    web.port = ask("Port WebAdmin", [&](std::string_view value) {
        return listener_port(value) && value != (web.scheme == "https" ? "80" : "443");
    }, web.scheme == "https" ? "443" : "80");
    auto node = default_node_dir();
    if (!node_directory_valid(node)) {
        node = ask("Katalog Node.js 24 LTS z npm", node_directory_valid);
    }
    web.node = fs::canonical(node);
    validate_node(web.node);
    web.jobs = detected_cpus();
    require(build_jobs(web.jobs), "Nie można ustalić liczby procesorów do kompilacji");
    web.bind = detect_wan_ipv4();
    return web;
}

std::string setup_apache_config(const WebSetupSettings& web, const fs::path& socket, const std::string& port) {
    require((web.scheme == "https" && web.certificate) || (web.scheme == "http" && !web.certificate),
            "Nieprawidłowe ustawienia HTTP lub HTTPS dla kreatora");
    std::string authority;
    for (const auto letter : web.domain) {
        if (letter == '.') {
            authority += '\\';
        }
        authority += letter;
    }
    authority += port == (web.scheme == "https" ? "443" : "80") ? "(?::" + port + ")?" : ':' + port;
    const auto endpoint = web.bind + ':' + port;
    std::string result(site_header);
    result += "Listen " + endpoint + ' ' + web.scheme + "\n<VirtualHost " + endpoint + ">\n    ServerName " + web.domain + '\n';
    if (web.certificate) {
        result += "    SSLEngine On\n    SSLCertificateFile \"" + web.certificate->chain.string() +
            "\"\n    SSLCertificateKeyFile \"" + web.certificate->key.string() +
            "\"\n    SSLProtocol -all +TLSv1.2 +TLSv1.3\n";
    }
    result += "    ProxyRequests Off\n    ProxyAddHeaders Off\n    TraceEnable Off\n    RewriteEngine On\n"
        "    RewriteCond %{HTTP_HOST} !^" + authority + "$ [NC]\n"
        "    RewriteRule ^ - [F,END]\n    LimitRequestBody 16384\n    ProxyTimeout 8\n"
        "    ProxyPass \"/\" \"unix:" + socket.string() + "|http://localhost/\" retry=0\n</VirtualHost>\n";
    return result;
}

std::string reserve_setup_port(const WebSetupSettings& web, const std::string& requested) {
    require(requested.empty() || (listener_port(requested) && requested != web.port),
            "Port kreatora musi być inny niż port WebAdmin");
    for (int attempt = 0; attempt < 8; ++attempt) {
        const FileDescriptor probe(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_port = htons(requested.empty() ? std::uint16_t{} : static_cast<std::uint16_t>(std::stoi(requested)));
        const auto* address = reinterpret_cast<const sockaddr*>(&endpoint);
        socklen_t size = sizeof(endpoint);
        require(probe && ::inet_pton(AF_INET, web.bind.c_str(), &endpoint.sin_addr) == 1 &&
            ::bind(probe.get(), address, size) == 0 &&
            ::getsockname(probe.get(), reinterpret_cast<sockaddr*>(&endpoint), &size) == 0,
            "Nie można wybrać wolnego portu kreatora");
        auto selected = std::to_string(ntohs(endpoint.sin_port));
        if (selected != web.port && listener_port(selected)) {
            return selected;
        }
    }
    throw upgrade::Error("Nie można wybrać wolnego portu kreatora");
}

void configure_apache() {
    run({"apache2ctl", "configtest"});
    run({"systemctl", "reload-or-restart", "apache2.service"});
}

SetupApacheSite::SetupApacheSite(const WebSetupSettings& web, const fs::path& socket, const std::string& requested) {
    if (clear_expired_setup()) {
        configure_apache();
    }
    const auto port = reserve_setup_port(web, requested);
    publish(site_path, setup_apache_config(web, socket, port), 0644);
    published_ = true;
    try {
        Strings modules{"a2enmod", "proxy", "proxy_http", "rewrite", "headers"};
        if (web.certificate) { modules.emplace_back("ssl"); }
        run(std::move(modules));
        run({"a2ensite", site_name});
        configure_apache();
        origin_ = installer::origin(web.scheme, web.domain, port);
    } catch (...) {
        recover_from_interrupt();
        try {
            close();
        } catch (const std::exception& error) {
            std::cerr << "Cannot remove temporary Apache site: " << error.what() << '\n';
        }
        throw;
    }
}

SetupApacheSite::~SetupApacheSite() {
    try {
        close();
    } catch (const std::exception& error) {
        std::cerr << "Cannot remove temporary Apache site: " << error.what() << '\n';
    }
}

void SetupApacheSite::close() {
    if (published_) {
        if (exists_entry(site_link)) {
            run({"a2dissite", site_name});
        }
        fs::remove(site_path);
        configure_apache();
        published_ = false;
    }
}

SetupPortal::SetupPortal(const fs::path& support, const fs::path& socket, const fs::path& assets,
                         const std::string& token, const Json& options, const Json& context) {
    std::array<int, 2> channels{};
    require(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, channels.data()) == 0,
            "Nie można utworzyć kanału instalatora WWW");
    socket_ = FileDescriptor(channels[0]);
    FileDescriptor child(channels[1]);
    pid_ = ::fork();
    require(pid_ >= 0, "Nie można uruchomić instalatora WWW");
    if (pid_ == 0) {
        ::signal(SIGTERM, SIG_DFL);
        ::signal(SIGINT, SIG_DFL);
        if (::dup2(child.get(), STDIN_FILENO) < 0 || ::dup2(child.get(), STDOUT_FILENO) < 0) {
            ::_exit(126);
        }
        ::execl(support.c_str(), support.c_str(), "web-setup", static_cast<char*>(nullptr));
        ::_exit(127);
    }
    // Close the parent copy of the peer before waiting for a response.
    child = FileDescriptor{};
    try {
        const timeval timeout{5, 0};
        require(::setsockopt(socket_.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
                "Nie można ustawić czasu oczekiwania instalatora WWW");
        send({{"socket", socket.string()}, {"token", token}, {"options", options}, {"form_context", context},
              {"assets", assets.string()}});
        const auto ready = receive(Clock::now() + 10s);
        require(ready && ready->value("bound", false), "Nie można uruchomić instalatora WWW");
    } catch (...) {
        stop();
        throw;
    }
}

SetupPortal::~SetupPortal() {
    stop();
}

void SetupPortal::stop() noexcept {
    if (pid_ > 0) {
        (void)::kill(pid_, SIGTERM);
        int status{};
        while (::waitpid(pid_, &status, 0) < 0 && errno == EINTR) {}
        pid_ = -1;
    }
}

void SetupPortal::send(const Json& value) {
    const auto message = value.dump() + '\n';
    require(message.size() <= 128 * 1024, "Wiadomość instalatora WWW jest za duża");
    auto bytes = std::string_view(message);
    while (!bytes.empty()) {
        const auto count = ::send(socket_.get(), bytes.data(), bytes.size(), MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR) {
            check_interrupted();
            continue;
        }
        require(count > 0, "Instalator WWW zakończył działanie.");
        bytes.remove_prefix(static_cast<std::size_t>(count));
    }
}

std::optional<Json> SetupPortal::receive(std::optional<Clock::time_point> deadline) {
    for (;;) {
        check_interrupted();
        const auto line = pending_.find('\n');
        if (line != pending_.npos) {
            auto result = read_json(std::string_view(pending_).substr(0, line));
            pending_.erase(0, line + 1);
            return std::optional<Json>(std::in_place, std::move(result));
        }
        if (deadline && Clock::now() >= *deadline) {
            return std::nullopt;
        }
        pollfd input{socket_.get(), POLLIN, 0};
        const auto ready = ::poll(&input, 1, 200);
        if (ready == 0 || (ready < 0 && errno == EINTR)) {
            continue;
        }
        require(ready > 0, "Nie można odczytać odpowiedzi instalatora WWW");
        std::array<char, 4096> buffer{};
        const auto count = ::recv(socket_.get(), buffer.data(), buffer.size(), 0);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count == 0) {
            return std::nullopt;
        }
        require(count > 0, "Nie można odczytać odpowiedzi instalatora WWW");
        pending_.append(buffer.data(), static_cast<std::size_t>(count));
        require(pending_.size() <= 128 * 1024, "Odpowiedź instalatora WWW jest za duża");
    }
}

void SetupPortal::start(const std::string& selected_origin) {
    send({{"origin", selected_origin}});
}

Json SetupPortal::wait_for_form() {
    auto message = receive();
    require(message && message->contains("form"), "Instalator WWW zakończył działanie.");
    return std::move(message->at("form"));
}

void SetupPortal::update(std::string message) {
    send({{"status", {{"state", "running"}, {"message", std::move(message)}}}});
}

void SetupPortal::finish(const Json& result) {
    try {
        send({{"status", result}});
        (void)receive(Clock::now() + 15s);
    } catch (const std::exception&) {
        // The temporary portal may have closed while the installer was running.
    }
}

} // namespace dc24h::installer
