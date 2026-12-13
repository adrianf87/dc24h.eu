#include "apache_https_fixture.hpp"

#include <openssl/err.h>

#include <poll.h>
#include <signal.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <iostream>
#include <mutex>
#include <sstream>
#include <thread>

namespace {
using namespace process_test;

constexpr std::string_view marker = "UPSTREAM_MARKER";
const HttpHeaders form{{"Content-Type", "application/x-www-form-urlencoded"}, {"X-DC24H-Admin", "1"},
                       {"Origin", "https://dc24h.eu"}};
const std::string grant = [] {
    std::string value;
    for (int i = 0; i < 32; ++i) {
        value += "ab";
    }
    return value;
}();
const std::string session_id(32, 'c');
const std::string csrf(64, 'e');

struct UpstreamRequest {
    std::string method;
    std::string path;
    HttpHeaders headers;
    std::string body;
};

class Backend {
public:
    Backend() : listener_(reserve_apache_port()) {
        require(::listen(listener_.get(), 8) == 0, "Cannot listen on the proxy fixture");
    }

    unsigned port() const { return socket_port(listener_); }

    void start() {
        worker_ = std::jthread([this](std::stop_token stopped) {
            try {
                while (!stopped.stop_requested()) {
                    pollfd ready{listener_.get(), POLLIN, 0};
                    const auto status = ::poll(&ready, 1, 100);
                    if (status < 0 && errno == EINTR) {
                        continue;
                    }
                    require(status >= 0, "Upstream poll failed");
                    if (status > 0) {
                        serve();
                    }
                }
            } catch (const std::exception& exception) {
                const std::lock_guard lock(mutex_);
                failure_ = exception.what();
            }
        });
    }

    std::vector<UpstreamRequest> since(std::size_t offset) const {
        const std::lock_guard lock(mutex_);
        require(failure_.empty(), failure_);
        return {seen_.begin() + static_cast<std::ptrdiff_t>(offset), seen_.end()};
    }

    std::size_t count() const {
        const std::lock_guard lock(mutex_);
        require(failure_.empty(), failure_);
        return seen_.size();
    }

private:
    void serve() {
        const Fd peer(::accept4(listener_.get(), nullptr, nullptr, SOCK_CLOEXEC));
        require(peer.get() >= 0, "Cannot accept upstream connection");
        const timeval timeout{3, 0};
        require(::setsockopt(peer.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
                ::setsockopt(peer.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
                "Cannot set upstream socket timeouts");
        std::string wire;
        const auto receive = [&] {
            std::array<char, 4096> bytes{};
            const auto count = ::recv(peer.get(), bytes.data(), bytes.size(), 0);
            require(count > 0, "Incomplete fixture upstream request");
            wire.append(bytes.data(), static_cast<std::size_t>(count));
            require(wire.size() <= 65536, "Fixture upstream request exceeded its bound");
        };
        auto header_end = wire.find("\r\n\r\n");
        while (header_end == wire.npos) {
            receive();
            header_end = wire.find("\r\n\r\n");
        }
        UpstreamRequest request;
        std::istringstream input(wire.substr(0, header_end));
        std::string line;
        std::getline(input, line);
        std::istringstream first_line(line);
        require(static_cast<bool>(first_line >> request.method >> request.path), "Invalid fixture upstream request line");
        while (std::getline(input, line)) {
            const auto colon = line.find(':');
            require(colon != line.npos, "Invalid fixture upstream header");
            auto name = line.substr(0, colon);
            std::transform(name.begin(), name.end(), name.begin(), [](unsigned char ch) {
                return static_cast<char>(std::tolower(ch));
            });
            const auto first = line.find_first_not_of(" \t", colon + 1);
            const auto last = line.find_last_not_of("\r \t");
            request.headers[name] = first == line.npos || first > last ? "" : line.substr(first, last - first + 1);
        }
        const auto body_start = header_end + 4;
        const auto length = request.headers.contains("content-length")
            ? std::stoul(request.headers.at("content-length")) : 0UL;
        while (wire.size() - body_start < length) {
            receive();
        }
        request.body = wire.substr(body_start, length);
        {
            const std::lock_guard lock(mutex_);
            seen_.push_back(std::move(request));
        }
        constexpr std::string_view payload = R"({"ok":true,"marker":"UPSTREAM_MARKER"})";
        const std::string response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: private\r\n"
                                     "Connection: close\r\nContent-Length: " + std::to_string(payload.size()) +
                                     "\r\n\r\n" + std::string(payload);
        std::string_view pending(response);
        while (!pending.empty()) {
            const auto sent = ::send(peer.get(), pending.data(), pending.size(), MSG_NOSIGNAL);
            require(sent > 0, "Cannot write fixture upstream response");
            pending.remove_prefix(static_cast<std::size_t>(sent));
        }
    }

    Fd listener_;
    mutable std::mutex mutex_;
    std::vector<UpstreamRequest> seen_;
    std::string failure_;
    std::jthread worker_;
};

struct Exchange {
    HttpResponse response;
    std::vector<UpstreamRequest> upstream;
};

void check_template(const fs::path& example) {
    const auto text = read_file(example);
    std::istringstream lines(text);
    for (std::string line; std::getline(lines, line);) {
        const auto first = line.find_first_not_of(" \t");
        if (first == line.npos || line[first] == '#') {
            continue;
        }
        std::transform(line.begin(), line.end(), line.begin(), [](unsigned char ch) {
            return static_cast<char>(std::tolower(ch));
        });
        require(line.find("unix:") == line.npos && line.find("bearer ") == line.npos,
                "Proxy directive contains a socket target or service token");
    }
    const auto local = text.find("Require local");
    require(text.find("ProxyRequests Off") != text.npos && local != text.npos &&
            text.find("Require local", local + 1) != text.npos, "Missing local-only proxy policy");
}

void check_mismatched_key(ApacheOptions options, const std::string& openssl, const fs::path& folder) {
    const auto key = folder / "wrong.key";
    run_command({openssl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key.string()},
                folder / "key.log", "Generate unrelated test key", 15s);
    options.tls->key = key;
    try {
        const ApacheFixture invalid(options);
    } catch (const std::runtime_error& error) {
        const std::string_view message(error.what());
        require(message.find("do not match") != message.npos || message.find("mismatch") != message.npos,
                "Apache gave an unexpected mismatched-key diagnostic: " + std::string(message));
        return;
    }
    throw std::runtime_error("Apache started with a mismatched private key");
}

class ProxyChecks {
public:
    ProxyChecks(const ApacheFixture& server, const Backend& backend, fs::path ca)
        : server_(server), backend_(backend), ca_(std::move(ca)),
          upstream_host_("127.0.0.1:" + std::to_string(backend.port())), upstream_origin_("http://" + upstream_host_) {}

    void static_and_redirect(std::string_view index) const;
    void allowed_requests() const;
    void stripped_headers() const;
    void forbidden_requests() const;
    void protocol_policy() const;

private:
    Exchange exchange(const HttpRequest& request, bool plain = false) const;
    TlsSession tls(const Fd& socket, int version = 0) const;
    std::string raw_request(std::string_view request) const;
    void denied(const HttpRequest& request) const;

    const ApacheFixture& server_;
    const Backend& backend_;
    const fs::path ca_;
    const std::string upstream_host_;
    const std::string upstream_origin_;
};

Exchange ProxyChecks::exchange(const HttpRequest& request, bool plain) const {
    const auto count = backend_.count();
    auto response = apache_request(plain ? server_.http_port() : server_.https_port(), request, plain ? fs::path{} : ca_);
    return {std::move(response), backend_.since(count)};
}

TlsSession ProxyChecks::tls(const Fd& socket, int version) const {
    const auto context = trust_loopback_certificate(ca_);
    SSL_CTX_set_options(context.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);
    if (version != 0) {
        require(SSL_CTX_set_min_proto_version(context.get(), version) == 1 &&
                SSL_CTX_set_max_proto_version(context.get(), version) == 1, "Cannot select fixture TLS version");
    }
    auto peer = apache_tls_session(context, socket);
    require(SSL_connect(peer.get()) == 1, "Verified proxy TLS handshake failed");
    return peer;
}

std::string ProxyChecks::raw_request(std::string_view request) const {
    const auto socket = connect_apache(server_.https_port());
    const auto peer = tls(socket);
    std::size_t written = 0;
    require(SSL_write_ex(peer.get(), request.data(), request.size(), &written) == 1 && written == request.size(),
            "Raw proxy request write failed");
    std::string response;
    std::array<char, 4096> bytes{};
    for (;;) {
        const auto count = SSL_read(peer.get(), bytes.data(), static_cast<int>(bytes.size()));
        if (count <= 0) {
            require(SSL_get_error(peer.get(), count) == SSL_ERROR_ZERO_RETURN, "Raw proxy request failed or timed out");
            return response;
        }
        response.append(bytes.data(), static_cast<std::size_t>(count));
        require(response.size() <= 65536, "Raw proxy response exceeded its bound");
    }
}

void ProxyChecks::static_and_redirect(std::string_view index) const {
    const auto page = exchange({});
    require(page.response.status == 200 && page.response.body == index && page.upstream.empty(), "Missing static index");
    require(page.response.header("Strict-Transport-Security") == "max-age=300" &&
            page.response.header("Content-Security-Policy").find("frame-ancestors 'none'") != std::string_view::npos,
            "Missing static HTTPS security headers");
    for (int version : {TLS1_2_VERSION, TLS1_3_VERSION}) {
        const auto socket = connect_apache(server_.https_port());
        require(SSL_version(tls(socket, version).get()) == version, "Incorrect TLS version");
    }
    for (const auto* host : {apache_hostname, "untrusted.example"}) {
        const auto result = exchange({.path = "/assets/panel.js?sample=1", .headers = {{"Host", host}}}, true);
        require(result.response.status == 301 && result.response.header("Location") ==
                "https://dc24h.eu:" + std::to_string(server_.https_port()) + "/assets/panel.js?sample=1" &&
                result.response.header("Strict-Transport-Security").empty() && result.upstream.empty(),
                "Static HTTP redirect did not use the canonical host");
    }
    for (const auto* path : {"/.env", "/admin.token", "/link.txt"}) {
        const auto result = exchange({.path = path});
        require(result.response.status == 403 && result.upstream.empty() &&
                result.response.body.find("PRIVATE_FIXTURE_NOT_FOR_HTTP") == result.response.body.npos,
                "Private file was not blocked");
    }
}

void ProxyChecks::allowed_requests() const {
    for (const auto* path : {"/admin-api/v1/status", "/admin-api/v1/health", "/admin-api/v1/users",
                             "/admin-api/v1/admin", "/admin-api/v1/management", "/admin-api/v1/management/configuration",
                             "/admin-api/v1/accounts?after=0", "/admin-api/v1/accounts/15", "/admin-api/v1/bans?state=active"}) {
        const auto result = exchange({.path = path, .headers = {{"Sec-Fetch-Site", "none"}}});
        require(result.response.status == 200 && result.response.body.find(marker) != result.response.body.npos &&
                result.response.header("Cache-Control") == "no-store" && result.upstream.size() == 1,
                "Allowlisted GET failed: " + std::string(path));
        const auto& item = result.upstream.front();
        require(item.method == "GET" && item.path == path && item.headers.at("host") == upstream_host_ &&
                !item.headers.contains("origin"), "Allowlisted GET reached the backend with changed fields");
    }

    const auto revision = "revision=" + std::string(64, 'a');
    const std::vector<std::pair<std::string_view, std::string>> writes{
        {"/admin-api/v1/admin/access", "actor_id=1&proof=abc"},
        {"/admin-api/v1/audit", "actor_id=1&proof=abc&after=0"},
        {"/admin-api/v1/accounts", "name=ada"},
        {"/admin-api/v1/accounts/15/role", "role=operator"},
        {"/admin-api/v1/bans", "subject=1"},
        {"/admin-api/v1/bans/15/revoke", "proof=abc"},
        {"/admin-api/v1/management/authorize", "operation=configuration.read"},
        {"/admin-api/v1/management/configuration", revision + "&network_max_connections=256"},
        {"/admin-api/v1/management/configuration/write", revision + "&network_max_connections=256"},
        {"/admin-api/v1/management/configuration/restore", revision},
        {"/admin-api/v1/audit", "a=" + std::string(6998, 'b')}
    };
    auto same_origin = form;
    same_origin["Sec-Fetch-Site"] = "same-origin";
    for (const auto& [path, body] : writes) {
        const auto result = exchange({"POST", path, same_origin, body});
        require(result.response.status == 200 && result.upstream.size() == 1, "Allowlisted POST failed: " + std::string(path));
        const auto& item = result.upstream.front();
        require(item.method == "POST" && item.path == path && item.body == body &&
                item.headers.at("origin") == upstream_origin_ && item.headers.at("x-dc24h-admin") == "1",
                "Allowlisted POST reached the backend with changed fields");
    }
}

void ProxyChecks::stripped_headers() const {
    const HttpHeaders headers{{"Authorization", "Bearer PROXYSECRETTOKEN"}, {"Cookie", "proxysecretcookie=1"},
                              {"X-Forwarded-For", "203.0.113.50"}, {"X-Forwarded-Host", "client.example"},
                              {"Forwarded", "for=203.0.113.50"}, {"X-DC24H-Admin-Grant", grant},
                              {"X-DC24H-Session", session_id}, {"X-DC24H-Csrf", csrf},
                              {"Origin", "https://dc24h.eu"}, {"Sec-Fetch-Site", "same-origin"}};
    const auto result = exchange({.path = "/admin-api/v1/status", .headers = headers});
    require(result.response.status == 200 && result.upstream.size() == 1, "Expected one permitted authenticated GET");
    require(result.response.body.find("PROXYSECRETTOKEN") == result.response.body.npos &&
            result.response.body.find(grant) == result.response.body.npos, "Client secrets appeared in the response");
    const auto& received = result.upstream.front().headers;
    for (const auto* name : {"authorization", "cookie", "x-forwarded-for", "x-forwarded-host", "forwarded"}) {
        require(!received.contains(name), "Proxy forwarded a stripped header: " + std::string(name));
    }
    require(received.at("x-dc24h-admin-grant") == grant && received.at("x-dc24h-session") == session_id &&
            received.at("x-dc24h-csrf") == csrf && received.at("origin") == upstream_origin_ &&
            received.at("host") == upstream_host_, "Proxy changed a permitted header");

    for (const HttpHeaders& invalid : {HttpHeaders{{"X-DC24H-Admin-Grant", "not-a-grant"}},
                                      HttpHeaders{{"X-DC24H-Session", std::string(32, 'C')}, {"X-DC24H-Csrf", "not-csrf"}}}) {
        auto fields = form;
        fields.insert(invalid.begin(), invalid.end());
        const auto post = exchange({"POST", "/admin-api/v1/audit", fields, "a=b"});
        require(post.response.status == 200 && post.upstream.size() == 1, "A stripped header blocked a permitted POST");
        const auto& forwarded = post.upstream.front().headers;
        require(!forwarded.contains("x-dc24h-admin-grant") && !forwarded.contains("x-dc24h-session") &&
                !forwarded.contains("x-dc24h-csrf"), "Proxy forwarded an invalid credential");
    }
}

void ProxyChecks::denied(const HttpRequest& request) const {
    const auto result = exchange(request);
    require(result.response.status == 403 && result.response.body.find(marker) == result.response.body.npos &&
            result.upstream.empty() && result.response.header("Cache-Control") == "no-store" &&
            result.response.header("Strict-Transport-Security") == "max-age=300",
            "Incorrect response for forbidden " + std::string(request.method) + " " + std::string(request.path));
}

void ProxyChecks::forbidden_requests() const {
    for (const auto* path : {"/api/v1/health", "/api/v1/status", "/admin-api", "/admin-api/v1/private",
                             "/admin-api/v1/status/extra", "/admin-api/v1/accounts/0", "/admin-api/v1/accounts/15/role",
                             "/admin-api/v1/admin/access", "/admin-api/v1/bans/15/revoke", "/admin-api/v1/management/authorize",
                             "/admin-api/v1/management/configuration/write", "/admin-api/v1/management/configuration/restore"}) {
        denied({.path = path});
    }
    for (const auto* path : {"/admin-api/v1/status", "/admin-api/v1/accounts/15", "/admin-api/v1/management",
                             "/admin-api/v1/management/authorize/extra", "/admin-api/v1/management/write",
                             "/admin-api/v1/management/configuration/extra", "/admin-api/v1/management/configuration/write/extra"}) {
        denied({"POST", path, form, "revision=1"});
    }
    denied({"GET", "/admin-api/v1/status", {{"Origin", "https://client.example"}}});
    denied({"GET", "/admin-api/v1/status", {{"Sec-Fetch-Site", "cross-site"}}});
    denied({"GET", "/admin-api/v1/status", {{"Host", "client.example"}}});
    denied({"GET", "/admin-api/v1/status", {{"Content-Length", "1"}}, "x"});

    auto wrong_origin = form;
    wrong_origin["Origin"] = "https://client.example";
    denied({"POST", "/admin-api/v1/management/configuration/write", wrong_origin, "revision=1"});
    auto missing_origin = form;
    missing_origin.erase("Origin");
    denied({"POST", "/admin-api/v1/audit", missing_origin, "a=b"});
    auto wrong_type = form;
    wrong_type["Content-Type"] = "text/plain";
    denied({"POST", "/admin-api/v1/audit", wrong_type, "a=b"});
    auto wrong_admin = form;
    wrong_admin["X-DC24H-Admin"] = "2";
    denied({"POST", "/admin-api/v1/audit", wrong_admin, "a=b"});

    const auto oversize = exchange({"POST", "/admin-api/v1/audit", form, std::string(7001, 'a')});
    require((oversize.response.status == 403 || oversize.response.status == 413) &&
            oversize.response.body.find(marker) == oversize.response.body.npos && oversize.upstream.empty(),
            "Oversize body was not blocked");
    const auto redirect = exchange({.path = "/admin-api/v1/status?sample=1"}, true);
    require(redirect.response.status == 301 && redirect.response.header("Location").starts_with("https://dc24h.eu:") &&
            redirect.upstream.empty(), "HTTP API request was not redirected to HTTPS");
}

void ProxyChecks::protocol_policy() const {
    const auto before = backend_.count();
    const auto trace = raw_request("TRACE /admin-api/v1/status HTTP/1.1\r\nHost: dc24h.eu\r\nConnection: close\r\n\r\n");
    require((trace.find(" 405 ") != trace.npos || trace.find(" 403 ") != trace.npos || trace.find(" 501 ") != trace.npos) &&
            trace.find(marker) == trace.npos, "TRACE was not rejected");
    const auto absolute = raw_request("GET http://127.0.0.1:9/secret HTTP/1.1\r\nHost: dc24h.eu\r\nConnection: close\r\n\r\n");
    require(absolute.find(marker) == absolute.npos, "Forward-proxy request reached the adapter");
    const auto chunked = raw_request("POST /admin-api/v1/audit HTTP/1.1\r\nHost: dc24h.eu\r\nTransfer-Encoding: chunked\r\n"
                                     "Content-Type: application/x-www-form-urlencoded\r\nX-DC24H-Admin: 1\r\n"
                                     "Origin: https://dc24h.eu\r\nConnection: close\r\n\r\n3\r\na=b\r\n0\r\n\r\n");
    require(chunked.find(" 403 ") != chunked.npos && chunked.find(marker) == chunked.npos && backend_.since(before).empty(),
            "Disallowed HTTP framing reached the adapter");

    const auto context = trust_loopback_certificate(ca_);
    require(SSL_CTX_set_cipher_list(context.get(), "ALL:@SECLEVEL=0") == 1, "Cannot configure legacy TLS probe");
    for (const int version : {TLS1_VERSION, TLS1_1_VERSION}) {
        require(SSL_CTX_set_min_proto_version(context.get(), version) == 1 &&
                SSL_CTX_set_max_proto_version(context.get(), version) == 1, "Cannot configure legacy TLS version");
        const auto socket = connect_apache(server_.https_port());
        const auto peer = apache_tls_session(context, socket);
        ERR_clear_error();
        require(SSL_connect(peer.get()) != 1 && ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_TLSV1_ALERT_PROTOCOL_VERSION,
                "Apache did not reject legacy TLS with a protocol version alert");
    }
}

void run(const std::string& apache, const fs::path& modules, const fs::path& example, const std::string& openssl) {
    check_template(example);
    const TestDirectory directory("dc24h-apache-proxy");
    fs::permissions(directory.path, fs::perms::group_exec | fs::perms::others_exec, fs::perm_options::add);
    const auto assets = directory.path / "public";
    fs::create_directories(assets / "assets");
    const auto publish = [&](const fs::path& path, std::string_view content) {
        write_private_file(path, content);
        fs::permissions(path, fs::perms::group_read | fs::perms::others_read, fs::perm_options::add);
    };
    constexpr std::string_view index = "<!doctype html><title>dc24h.eu</title><h1>HTTPS fixture</h1>\n";
    publish(assets / "index.html", index);
    publish(assets / "assets" / "panel.js", R"(export const project = "dc24h.eu";)" "\n");
    for (const auto* path : {".env", "admin.token"}) {
        publish(assets / path, "PRIVATE_FIXTURE_NOT_FOR_HTTP");
    }
    const auto outside = directory.path / "outside.txt";
    publish(outside, "PRIVATE_FIXTURE_NOT_FOR_HTTP");
    fs::create_symlink(outside, assets / "link.txt");

    Backend backend;
    const auto credentials = make_preview_certificate(directory.path, openssl);
    const ApacheOptions options{apache, modules, example, assets, credentials, false, {}, backend.port()};
    check_mismatched_key(options, openssl, directory.path);
    const ApacheFixture server(options);
    backend.start();

    const ProxyChecks checks(server, backend, credentials.cert);
    checks.static_and_redirect(index);
    checks.allowed_requests();
    checks.stripped_headers();
    checks.forbidden_requests();
    checks.protocol_policy();
    const auto log = server.logs();
    for (const auto secret : {std::string_view("PROXYSECRETTOKEN"), std::string_view(grant), std::string_view("proxysecretcookie")}) {
        require(log.find(secret) == log.npos, "Apache logged a client secret");
    }
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 5, "Expected Apache, its module directory, proxy template and OpenSSL");
        ::signal(SIGPIPE, SIG_IGN);
        run(argv[1], argv[2], argv[3], argv[4]);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
