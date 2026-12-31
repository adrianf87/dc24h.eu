#include "apache_https_fixture.hpp"

#include <curl/curl.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <system_error>
#include <thread>
#include <utility>

namespace process_test {
namespace {

void check_socket(int result, const char* message) {
    if (result < 0) {
        throw std::system_error(errno, std::generic_category(), message);
    }
}

sockaddr_in ipv4_address(unsigned port) {
    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    endpoint.sin_port = htons(static_cast<uint16_t>(port));
    return endpoint;
}

sockaddr_in6 ipv6_address(unsigned port) {
    sockaddr_in6 endpoint{};
    endpoint.sin6_family = AF_INET6;
    endpoint.sin6_addr = in6addr_loopback;
    endpoint.sin6_port = htons(static_cast<uint16_t>(port));
    return endpoint;
}

std::string config(const ApacheOptions& options, const fs::path& work, unsigned http, unsigned https) {
    const auto* user = ::geteuid() == 0 ? ::getpwnam("nobody") : ::getpwuid(::geteuid());
    require(user != nullptr, "Cannot identify Apache fixture user");
    const auto* group = ::getgrgid(user->pw_gid);
    require(group != nullptr, "Cannot identify Apache fixture group");
    constexpr std::array modules{"mpm_event", "authz_core", "authz_host", "headers", "dir", "mime", "alias", "autoindex"};
    auto result = "ServerRoot \"" + work.string() + "\"\nServerName localhost\n";
    const auto load = [&](const std::string& name) {
        result += "LoadModule " + name + "_module \"" + (options.modules / ("mod_" + name + ".so")).string() + "\"\n";
    };
    for (const auto* module : modules) {
        load(module);
    }
    if (options.tls) {
        load("socache_shmcb");
        load("ssl");
    }
    if (options.upstream_port != 0) {
        load("proxy");
        load("proxy_http");
    }
    if (options.remote) {
        load("rewrite");
    }
    const auto mime = work / "mime.types";
    write_private_file(mime, "text/html html\napplication/javascript js\ntext/css css\nimage/svg+xml svg\n"
                             "application/json json\nimage/x-icon ico\n");
    fs::permissions(mime, fs::perms::others_read | fs::perms::group_read, fs::perm_options::add);
    result += "PidFile \"" + (work / "apache.pid").string() + "\"\nErrorLog \"" + (work / "error.log").string() +
              "\"\nDefaultRuntimeDir \"" + work.string() + "\"\nUser " + user->pw_name + "\nGroup " + group->gr_name +
              "\nStartServers 1\nServerLimit 1\nThreadsPerChild 8\nMaxRequestWorkers 8\nTimeout 5\n"
              "TypesConfig \"" + mime.string() + "\"\n";
    auto vhosts = read_file(options.example);
    if (options.remote) {
        require(options.tls.has_value(), "Remote Apache fixture requires TLS");
        result += "SSLSessionCache \"shmcb:" + (work / "ssl-cache").string() + "(512000)\"\n";
        const auto port = std::to_string(https);
        replace_text(vhosts, "127.0.0.1:8443", "127.0.0.1:" + port);
        replace_text(vhosts, "localhost:8443", "localhost:" + port);
        replace_text(vhosts, "/etc/dc24h/remote-tls/fullchain.pem", options.tls->cert.string());
        replace_text(vhosts, "/etc/dc24h/remote-tls/privkey.pem", options.tls->key.string());
        replace_text(vhosts, "http://127.0.0.1:4182", "http://127.0.0.1:" + std::to_string(options.upstream_port));
        replace_text(vhosts, "/usr/local/share/dc24h/webadmin", options.assets.string());
    } else if (options.tls) {
        result += "SSLSessionCache \"shmcb:" + (work / "ssl-cache").string() + "(512000)\"\n"
                  "Listen 127.0.0.1:" + std::to_string(http) + "\nListen 127.0.0.1:" + std::to_string(https) + " https\n";
        if (options.ipv6) {
            result += "Listen [::1]:" + std::to_string(https) + " https\n";
        }
        replace_text(vhosts, "<VirtualHost *:80>", "<VirtualHost *:" + std::to_string(http) + ">");
        replace_text(vhosts, "<VirtualHost *:443>", "<VirtualHost *:" + std::to_string(https) + ">");
        replace_text(vhosts, "https://dc24h.eu/", "https://dc24h.eu:" + std::to_string(https) + "/");
        replace_text(vhosts, "/etc/dc24h/webadmin-tls/fullchain.pem", options.tls->cert.string());
        replace_text(vhosts, "/etc/dc24h/webadmin-tls/privkey.pem", options.tls->key.string());
        if (options.upstream_port != 0) {
            replace_text(vhosts, "http://127.0.0.1:5173", "http://127.0.0.1:" + std::to_string(options.upstream_port));
        }
        replace_text(vhosts, "/usr/local/share/dc24h/webadmin", options.assets.string());
    } else {
        replace_text(vhosts, "127.0.0.1:8080", "127.0.0.1:" + std::to_string(http));
        replace_text(vhosts, "/usr/local/share/dc24h/webadmin", options.assets.string());
    }
    return result + options.inherited + '\n' + vhosts;
}

std::string lower(std::string_view text) {
    std::string result(text);
    std::transform(result.begin(), result.end(), result.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return result;
}

std::size_t add_header(char* data, std::size_t size, std::size_t count, void* context) {
    auto& response = *static_cast<HttpResponse*>(context);
    const std::string_view header(data, size * count);
    if (header.starts_with("HTTP/")) {
        response.headers.clear();
        response.cookies.clear();
    }
    const auto colon = header.find(':');
    if (colon != header.npos) {
        auto value = header.substr(colon + 1);
        value.remove_prefix(std::min(value.find_first_not_of(" \t"), value.size()));
        value = value.substr(0, value.find_last_not_of("\r\n \t") + 1);
        const auto key = lower(header.substr(0, colon));
        response.headers.insert_or_assign(key, value);
        if (key == "set-cookie") {
            response.cookies.emplace_back(value);
        }
    }
    return header.size();
}

std::size_t add_body(char* data, std::size_t size, std::size_t count, void* context) {
    auto& out = *static_cast<std::string*>(context);
    if (out.size() + size * count > 1024 * 1024) {
        return 0;
    }
    out.append(data, size * count);
    return size * count;
}

void append_header(curl_slist*& headers, const std::string& line) {
    auto* next = curl_slist_append(headers, line.c_str());
    require(next != nullptr, "Cannot allocate Apache fixture request header");
    headers = next;
}

} // namespace

void replace_text(std::string& text, std::string_view from, std::string_view to) {
    for (std::size_t offset = 0; (offset = text.find(from, offset)) != text.npos; offset += to.size()) {
        text.replace(offset, from.size(), to);
    }
}

TlsCredentials make_preview_certificate(const fs::path& directory, const std::string& openssl) {
    TlsCredentials credentials{directory / "preview.pem", directory / "preview.key"};
    create_loopback_certificate(openssl, credentials.cert, credentials.key, directory / "openssl.log",
                                "DNS:dc24h.eu,IP:127.0.0.1", apache_hostname);
    return credentials;
}

Fd reserve_apache_port(bool ipv6, unsigned port) {
    Fd socket(::socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    check_socket(socket.get(), "Open loopback reservation");
    if (ipv6) {
        const int yes = 1;
        check_socket(::setsockopt(socket.get(), IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes)), "Set IPv6-only socket");
        const auto address = ipv6_address(port);
        check_socket(::bind(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)), "Bind IPv6 loopback");
    } else {
        const auto address = ipv4_address(port);
        check_socket(::bind(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)), "Bind IPv4 loopback");
    }
    return socket;
}

unsigned socket_port(const Fd& socket) {
    sockaddr_in address{};
    socklen_t size = sizeof(address);
    check_socket(::getsockname(socket.get(), reinterpret_cast<sockaddr*>(&address), &size), "Read IPv4 loopback port");
    return ntohs(address.sin_port);
}

Fd connect_apache(unsigned port, bool ipv6) {
    Fd socket(::socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    check_socket(socket.get(), "Open Apache client");
    const timeval timeout{3, 0};
    check_socket(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), "Set read timeout");
    check_socket(::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)), "Set write timeout");
    if (ipv6) {
        const auto address = ipv6_address(port);
        check_socket(::connect(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)), "Connect to Apache");
    } else {
        const auto address = ipv4_address(port);
        check_socket(::connect(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)), "Connect to Apache");
    }
    return socket;
}

TlsSession apache_tls_session(const TlsContext& context, const Fd& socket, const char* hostname) {
    TlsSession session(SSL_new(context.get()), SSL_free);
    require(session && SSL_set_fd(session.get(), socket.get()) == 1 &&
            SSL_set_tlsext_host_name(session.get(), hostname) == 1 &&
            SSL_set1_host(session.get(), hostname) == 1, "Cannot configure Apache TLS client");
    return session;
}

std::string_view HttpResponse::header(std::string_view name) const {
    const auto found = headers.find(lower(name));
    return found == headers.end() ? std::string_view{} : std::string_view(found->second);
}

HttpResponse apache_request(unsigned port, const HttpRequest& request, const fs::path& ca, bool ipv6,
                            const std::string& source, long timeout_ms, std::string_view hostname) {
    const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl(curl_easy_init(), curl_easy_cleanup);
    require(curl != nullptr, "Cannot create Apache HTTP client");
    curl_slist* headers = nullptr;
    curl_slist* resolve = nullptr;
    struct FreeLists {
        curl_slist*& headers;
        curl_slist*& resolve;
        ~FreeLists() { curl_slist_free_all(headers); curl_slist_free_all(resolve); }
    } cleanup{headers, resolve};
    auto fields = request.headers;
    const auto host = std::string(hostname) + ':' + std::to_string(port);
    fields.try_emplace("Host", hostname == apache_hostname ? std::string(hostname) : host);
    fields.try_emplace("Connection", "close");
    for (const auto& [key, value] : fields) {
        append_header(headers, key + ": " + value);
    }
    append_header(resolve, host + (ipv6 ? ":[::1]" : ":127.0.0.1"));
    const auto url = (ca.empty() ? "http://" : "https://") + host + '/';
    const std::string method(request.method);
    const std::string target(request.path);
    HttpResponse result;

    curl_easy_setopt(curl.get(), CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl.get(), CURLOPT_RESOLVE, resolve);
    curl_easy_setopt(curl.get(), CURLOPT_PROXY, "");
    curl_easy_setopt(curl.get(), CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT_MS, timeout_ms);
    curl_easy_setopt(curl.get(), CURLOPT_CUSTOMREQUEST, method.c_str());
    // Keep the literal request target, including an empty query delimiter.
    curl_easy_setopt(curl.get(), CURLOPT_REQUEST_TARGET, target.c_str());
    if (method == "HEAD") {
        curl_easy_setopt(curl.get(), CURLOPT_NOBODY, 1L);
    }
    curl_easy_setopt(curl.get(), CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl.get(), CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1);
    curl_easy_setopt(curl.get(), CURLOPT_HEADERFUNCTION, add_header);
    curl_easy_setopt(curl.get(), CURLOPT_HEADERDATA, &result);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, add_body);
    curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &result.body);
    if (!request.body.empty()) {
        curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDSIZE, static_cast<long>(request.body.size()));
        curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, request.body.data());
    }
    if (!source.empty()) {
        curl_easy_setopt(curl.get(), CURLOPT_INTERFACE, source.c_str());
    }
    if (!ca.empty()) {
        curl_easy_setopt(curl.get(), CURLOPT_CAINFO, ca.c_str());
    }
    const auto status = curl_easy_perform(curl.get());
    if (status != CURLE_OK) {
        throw std::runtime_error(method + " " + std::string(request.path) + ": " + curl_easy_strerror(status));
    }
    require(curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &result.status) == CURLE_OK, "Missing HTTP status");
    return result;
}

ApacheFixture::ApacheFixture(const ApacheOptions& options) {
    fs::permissions(work_.path, fs::perms::group_exec | fs::perms::others_exec, fs::perm_options::add);
    const auto conf = work_.path / "httpd.conf";
    const auto log = work_.path / "process.log";
    const Fd input(::open("/dev/null", O_RDONLY | O_CLOEXEC));
    for (int attempt = 0; attempt < 4; ++attempt) {
        std::vector<std::string> command{options.executable, "-f", conf.string()};
        try {
            const auto http = options.remote ? Fd{} : reserve_apache_port();
            const auto https = options.tls ? reserve_apache_port() : Fd{};
            http_ = options.remote ? 0 : (attempt == 0 && options.first_http_port != 0
                ? options.first_http_port : socket_port(http));
            https_ = options.tls ? socket_port(https) : 0;
            const auto ipv6 = options.ipv6 ? reserve_apache_port(true, https_) : Fd{};
            write_private_file(conf, config(options, work_.path, http_, https_));
            Child check({options.executable, "-f", conf.string(), "-t"}, log);
            const auto code = check.wait(10s, "Apache syntax check");
            require(code == 0, "Apache syntax check failed: " + read_file(log));
        } catch (const std::system_error& error) {
            if (error.code() != std::errc::address_in_use) {
                throw;
            }
            continue;
        }

        const Fd output(::open(log.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC));
        command.push_back("-DFOREGROUND");
        server_ = std::make_unique<Child>(std::move(command), input.get(), output.get(), output.get(),
                                          std::vector<std::string>{"LC_ALL=C"}, true);
        const auto deadline = std::chrono::steady_clock::now() + 8s;
        const auto redirect = "https://dc24h.eu:" + std::to_string(https_) + '/';
        while (!server_->poll() && std::chrono::steady_clock::now() < deadline) {
            try {
                if (options.remote) {
                    // A client can check the listener before the mock backend starts.
                    (void)connect_apache(https_);
                    if (!server_->poll()) {
                        return;
                    }
                    continue;
                }
                const auto response = apache_request(http_, {}, {}, false, {}, 300);
                const bool ready = options.tls
                    ? response.status == 301 && response.header("Location") == redirect
                    : response.status == 200 && response.body.find(R"(data-webadmin-mode="static-preview")") != response.body.npos;
                if (ready && !server_->poll()) {
                    return;
                }
            } catch (const std::runtime_error&) {
                // A just-started listener is allowed to refuse the readiness request.
            }
            std::this_thread::sleep_for(50ms);
        }
        const auto diagnostic = logs();
        const bool competing_bind = server_->poll() && diagnostic.find("Address already in use") != diagnostic.npos;
        stop();
        if (!competing_bind) {
            throw std::runtime_error("Isolated Apache failed to start: " +
                                     diagnostic.substr(diagnostic.size() > 6000 ? diagnostic.size() - 6000 : 0));
        }
    }
    throw std::runtime_error("Isolated Apache could not bind test ports after four attempts");
}

ApacheFixture::~ApacheFixture() { stop(); }

std::string ApacheFixture::logs() const {
    std::string result = read_file(work_.path / "process.log");
    const auto errors = work_.path / "error.log";
    if (fs::exists(errors)) {
        result += '\n' + read_file(errors);
    }
    return result;
}

void ApacheFixture::stop() noexcept {
    if (!server_) {
        return;
    }
    const auto pid = server_->pid();
    try {
        if (!server_->poll()) {
            server_->signal(SIGTERM, "Apache fixture");
            server_->wait(5s, "Apache fixture shutdown");
        }
    } catch (const std::exception&) {
        if (pid > 0) {
            ::kill(-pid, SIGKILL);
        }
    }
    server_.reset();
}

} // namespace process_test
