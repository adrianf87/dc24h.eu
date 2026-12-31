#include "apache_https_fixture.hpp"
#include "apache_test_backend.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdlib>
#include <future>
#include <iostream>
#include <string_view>
#include <system_error>
#include <tuple>

#include <fcntl.h>
#include <signal.h>
#include <unistd.h>

namespace {

using namespace process_test;
using Json = nlohmann::json;

constexpr auto marker = "REMOTE_UPSTREAM_ONLY";
constexpr auto private_marker = "PRIVATE_FIXTURE_NOT_FOR_HTTP";
constexpr auto summary = "/remote/v1/summary";
const HttpHeaders cookie{{"Cookie", "dc24h_remote=fixture"}};

std::string_view env(const char* key) {
    const auto* value = std::getenv(key);
    return value == nullptr ? std::string_view{} : std::string_view(value);
}

class GatewayChecks {
public:
    GatewayChecks(const ApacheFixture& gateway, const ApacheBackend& backend, fs::path ca)
        : gateway_(gateway), backend_(backend), ca_(std::move(ca)),
          origin_("https://localhost:" + std::to_string(gateway.https_port())) {}

    void allowed_routes() const;
    void stripped_credentials() const;
    void denied_paths() const;
    void denied_metadata() const;
    void body_limits() const;
    void tls_policy() const;
    void hosted_endurance() const;

private:
    HttpResponse fetch(HttpRequest request) const;
    void denied(HttpRequest request) const;
    void expect_denied(std::string_view path, std::size_t before, const HttpResponse& response) const;

    const ApacheFixture& gateway_;
    const ApacheBackend& backend_;
    const fs::path ca_;
    const std::string origin_;
};

HttpResponse GatewayChecks::fetch(HttpRequest request) const {
    if (request.method == "POST" && request.body.empty()) {
        request.headers.try_emplace("Content-Length", "0");
    }
    return apache_request(gateway_.https_port(), request, ca_, false, {}, 4000, "localhost");
}

void GatewayChecks::expect_denied(std::string_view path, std::size_t before, const HttpResponse& response) const {
    const auto after = backend_.count();
    require(response.status != 200 && response.body.find(marker) == response.body.npos &&
            response.body.find(private_marker) == response.body.npos && after == before,
            "Remote gateway did not isolate " + std::string(path) + " (status " +
            std::to_string(response.status) + ", upstream requests " + std::to_string(after - before) + ")");
}

void GatewayChecks::denied(HttpRequest request) const {
    const auto before = backend_.count();
    expect_denied(request.path, before, fetch(std::move(request)));
}

void GatewayChecks::allowed_routes() const {
    const auto before = backend_.count();
    struct Route { std::string_view method, name; };
    const Route routes[]{
        {"GET", "challenge"}, {"POST", "login"}, {"GET", "session"}, {"GET", "summary"}, {"POST", "logout"},
        {"GET", "passkey/devices"}, {"POST", "passkey/login/options"}, {"POST", "passkey/login/finish"},
        {"POST", "passkey/enroll/options"}, {"POST", "passkey/enroll/finish"}, {"POST", "passkey/device/rename"},
        {"POST", "passkey/device/revoke"},
    };
    for (const auto& [method, name] : routes) {
        const auto path = "/remote/v1/" + std::string(name);
        const auto response = fetch({method, path, {{"Origin", origin_},
            {"Sec-Fetch-Site", name == "challenge" ? "none" : "same-origin"}, *cookie.begin()}});
        require(response.status == 200 && response.body == marker, "Allowed remote route was not proxied: " + path);
        require(response.header("Cache-Control") == "no-store" &&
                response.header("X-Content-Type-Options").find("nosniff") != std::string_view::npos &&
                response.header("Cross-Origin-Opener-Policy") == "same-origin" &&
                response.header("Cross-Origin-Resource-Policy") == "same-origin" &&
                response.header("Permissions-Policy").find("camera=()") != std::string_view::npos,
                "Missing remote gateway response headers");
    }
    const auto forwarded = backend_.since(before);
    require(forwarded.size() == std::size(routes), "Unexpected upstream request count");
    for (std::size_t index = 0; index < std::size(routes); ++index) {
        require(forwarded[index].method == routes[index].method &&
                forwarded[index].path == "/remote/v1/" + std::string(routes[index].name), "Unexpected upstream route");
    }
}

void GatewayChecks::stripped_credentials() const {
    const auto before = backend_.count();
    HttpHeaders sent{
        {"authorization", "Bearer browser-secret"}, {"proxy-authorization", "Basic browser-secret"},
        {"x-dc24h-admin-grant", "browser-grant"}, {"x-dc24h-session", "browser-session"},
        {"x-dc24h-csrf", "browser-csrf"}, {"x-forwarded-for", "192.0.2.1"},
        {"x-forwarded-port", "8443"}, {"x-forwarded-prefix", "/admin-api"}, {"x-forwarded-user", "owner"},
        {"x-forwarded-client-cert", "fake-cert"}, {"x-forwarded-uri", "/admin-api/v1/status"},
        {"x-forwarded-method", "POST"}, {"forwarded", "for=192.0.2.1"},
        {"x-original-url", "/api/v1/status"}, {"x-rewrite-url", "/api/v1/status"},
    };
    auto headers = sent;
    headers.insert(cookie.begin(), cookie.end());
    require(fetch({"GET", summary, headers}).status == 200, "Remote summary failed");
    const auto forwarded = backend_.since(before);
    require(forwarded.size() == 1, "Remote summary did not reach the backend once");
    const auto& received = forwarded.front().headers;
    for (const auto& [key, value] : sent) {
        require(!received.contains(key), "Browser-supplied header reached backend: " + key);
    }
    require(!received.contains("x-forwarded-host") && !received.contains("x-forwarded-server"),
            "Apache added proxy identity headers");
    require(received.at("host") == "127.0.0.1:" + std::to_string(backend_.port()),
            "Apache did not set the loopback backend host");
    require(received.at("cookie") == cookie.at("Cookie"), "Remote session cookie was not forwarded");
}

void GatewayChecks::denied_paths() const {
    for (const auto* path : {
        "/api/v1/status", "/admin-api/v1/management", "/management", "/inherited-service/summary",
        "/remote/v1/admin", "/remote/v1/wildcard",
        "/remote/v1/challenge/", "/remote/v1//challenge", "/remote/v1/Challenge", "/remote/v1/%73ummary",
        "/remote/v1/summary%2F", "/remote/v1/summary;ignored=1", "/remote/v1/../api/v1/status",
        "/remote/v1/%2e%2e/api/v1/status", "/.env", "/secret.ini", "/private.key", "/api.token", "/secret.sql",
        "/index.html", "/preview.html", "/assets/local-test.js", "/assets/main-test.js",
        "/remote/v1/%2573ummary", "/remote/v1/summary%2f",
        "/remote/v1/summary%5c", "/remote/v1/summary;ignored", "/remote/v1/summary%00", "/remote/v1/summary%0a",
        "/remote/v1/./summary", "/remote/v1/../v1/summary", "/remote/v1/%2e/summary", "/remote/v1/%2e%2e/v1/summary",
        "/remote/v1/passkey/device/revoke/", "/remote/v1/passkey/device/%72evoke",
        "/remote/v1/passkey/enroll/finish%2f", "/remote/v1/summary?admin=true", "/admin-api/v1/status%00",
    }) {
        denied({.path = path});
    }
}

void GatewayChecks::denied_metadata() const {
    const HttpHeaders origin{{"Origin", origin_}};
    const HttpHeaders foreign_origin{{"Origin", "https://evil.example"}};
    const HttpHeaders cross_site{{"Origin", origin_}, {"Sec-Fetch-Site", "cross-site"}};
    const HttpRequest cases[] = {
        {"GET", "/remote.html", {{"Host", "evil.example"}}},
        {"GET", summary, {{"Host", "evil.example"}}},
        {"GET", summary, {{"Host", "127.0.0.1:" + std::to_string(gateway_.https_port())}}},
        {"GET", "/remote/v1/login"},
        {"POST", "/remote/v1/challenge", origin, "{}"},
        {"HEAD", "/remote/v1/session"},
        {"OPTIONS", summary},
        {"PUT", "/remote/v1/logout", origin, "{}"},
        {"GET", "/remote/v1/summary?"},
        {"POST", "/remote/v1/login?", origin, "{}"},
        {"GET", "/remote/v1/summary?secret=1"},
        {"POST", "/remote/v1/login", foreign_origin, "{}"},
        {"POST", "/remote/v1/logout", {}, "{}"},
        {"GET", "/remote/v1/challenge", foreign_origin},
        {"GET", summary, {{"Sec-Fetch-Site", "cross-site"}}},
        {"GET", "/remote/v1/session", {{"Sec-Fetch-Site", "same-site"}}},
        {"POST", "/remote/v1/login", cross_site, "{}"},
        {"POST", "/remote/v1/passkey/enroll/options", {}, "{}"},
        {"POST", "/remote/v1/passkey/enroll/options", foreign_origin, "{}"},
        {"POST", "/remote/v1/passkey/device/revoke", {{"Origin", "null"}}, "{}"},
        {"GET", "/remote/v1/passkey/login/finish"},
        {"POST", "/remote/v1/passkey/login/options?challenge=1", origin, "{}"},
        {"POST", "/remote/v1/passkey/login/options?", origin, "{}"},
        {"POST", "/remote/v1/passkey/device/rename", cross_site, "{}"},
    };
    for (const auto& request : cases) {
        denied(request);
    }
    const auto trace = fetch({"TRACE", "/remote.html"});
    require(trace.status == 405, "Remote static portal accepted TRACE");
    const auto unrelated_target = "http://127.0.0.1:" + std::to_string(backend_.port()) + "/inherited-service/summary";
    denied({.path = unrelated_target});
    for (const auto* target : {"/remote/v1/summary?", "/remote/v1/summary?secret=1"}) {
        denied({.path = origin_ + target});
    }
}

void GatewayChecks::body_limits() const {
    for (const auto* path : {"/", "/remote.html", "/assets/remote-test.js"}) {
        require(fetch({.path = path}).status == 200, "Remote static route failed: " + std::string(path));
    }
    const HttpHeaders headers{{"Content-Type", "application/json"}, {"Origin", origin_}};
    const auto accepted = fetch({"POST", "/remote/v1/login", headers, std::string(2048, 'x')});
    require(accepted.status == 200 && accepted.body == marker, "Maximum-size login did not reach backend");
    denied({"POST", "/remote/v1/login", headers, std::string(2049, 'x')});
    denied({"POST", "/remote/v1/passkey/enroll/finish", headers, std::string(32769, 'x')});

    auto chunked = headers;
    chunked["Transfer-Encoding"] = "chunked";
    denied({"POST", "/remote/v1/login", chunked, "{}"});
    const auto empty = fetch({"GET", summary, {{"Content-Length", "0"}}});
    require(empty.status == 200 && empty.body == marker, "An empty GET did not reach backend");
    for (const auto* path : {"/remote/v1/challenge", "/remote/v1/session", summary}) {
        denied({"GET", path, {}, "x"});
    }
    denied({"GET", summary, {{"Transfer-Encoding", "chunked"}}, "x"});
}

void GatewayChecks::tls_policy() const {
    const auto before = backend_.count();
    const auto plaintext = connect_apache(gateway_.https_port());
    const auto host = "localhost:" + std::to_string(gateway_.https_port());
    const auto request = "GET /remote.html HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n";
    std::string reply;
    try {
        send_all(plaintext.get(), request);
        std::array<char, 4096> buffer{};
        const auto received = ::recv(plaintext.get(), buffer.data(), buffer.size(), 0);
        require(received >= 0 || errno == ECONNRESET, "Unexpected plaintext read error");
        if (received > 0) {
            reply.assign(buffer.data(), static_cast<std::size_t>(received));
        }
    } catch (const std::system_error& error) {
        require(error.code() == std::errc::connection_reset || error.code() == std::errc::broken_pipe,
                "Unexpected plaintext write error");
    }
    require(reply.find("200 OK") == reply.npos && reply.find("Remote portal fixture") == reply.npos &&
            backend_.count() == before, "Plaintext request reached the remote portal");

    const auto wrong_sni = apache_request(gateway_.https_port(), {"GET", summary, {{"Host", host}}},
                                          ca_, false, {}, 4000, "alternate.invalid");
    require(wrong_sni.status == 403 || wrong_sni.status == 421, "Apache did not require the localhost SNI");
    expect_denied(summary, before, wrong_sni);

    const auto trusted = trust_loopback_certificate(ca_);
    const TlsContext untrusted(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    require(untrusted != nullptr, "Cannot create untrusted TLS client");
    SSL_CTX_set_verify(untrusted.get(), SSL_VERIFY_PEER, nullptr);
    for (const auto& [context, name, failure] : {
        std::tuple{&trusted, "evil.example", X509_V_ERR_HOSTNAME_MISMATCH},
        std::tuple{&untrusted, "localhost", X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT},
    }) {
        const auto socket = connect_apache(gateway_.https_port());
        const auto peer = apache_tls_session(*context, socket, name);
        require(SSL_connect(peer.get()) != 1 && SSL_get_verify_result(peer.get()) == failure,
                "Remote certificate mismatch went undetected");
    }
    for (const auto version : {TLS1_2_VERSION, TLS1_3_VERSION}) {
        require(SSL_CTX_set_min_proto_version(trusted.get(), version) == 1 &&
                SSL_CTX_set_max_proto_version(trusted.get(), version) == 1, "Cannot pin TLS test version");
        const auto socket = connect_apache(gateway_.https_port());
        const auto peer = apache_tls_session(trusted, socket, "localhost");
        require(SSL_connect(peer.get()) == 1 && SSL_version(peer.get()) == version, "Remote TLS handshake failed");
        const auto* negotiated = SSL_get_current_cipher(peer.get());
        if (version == TLS1_2_VERSION) {
            require(SSL_CIPHER_get_kx_nid(negotiated) == NID_kx_ecdhe,
                    "Remote TLS 1.2 did not negotiate ephemeral ECDH");
        }
        const std::string_view cipher = SSL_CIPHER_get_name(negotiated);
        require(cipher.find("GCM") != cipher.npos || cipher.find("CHACHA20") != cipher.npos,
                "Remote TLS negotiated an unexpected cipher");
        require(SSL_write(peer.get(), request.data(), static_cast<int>(request.size())) == static_cast<int>(request.size()),
                "Cannot request remote portal over pinned TLS");
        std::string response;
        for (std::array<char, 4096> buffer{};;) {
            const auto received = SSL_read(peer.get(), buffer.data(), static_cast<int>(buffer.size()));
            if (received <= 0) {
                require(SSL_get_error(peer.get(), received) == SSL_ERROR_ZERO_RETURN ||
                        response.find("Remote portal fixture") != response.npos, "Cannot read remote TLS response");
                break;
            }
            response.append(buffer.data(), static_cast<std::size_t>(received));
            require(response.size() < 16384, "Remote portal fixture response is too large");
        }
        require(response.starts_with("HTTP/1.1 200 ") && response.find("Remote portal fixture") != response.npos,
                "Remote portal failed over pinned TLS");
    }
}

void GatewayChecks::hosted_endurance() const {
    if (env("GITHUB_ACTIONS") != "true") {
        std::cout << "Skipping hosted Ubuntu HTTPS endurance profile\n";
        return;
    }
    require(env("RUNNER_ENVIRONMENT") == "github-hosted" && env("RUNNER_OS") == "Linux",
            "HTTPS endurance requires a hosted Linux runner");
    const auto round_three = [](double value) { return std::round(value * 1000) / 1000; };
    Json reports = Json::object();
    for (const auto& [name, path, baseline] : {
        std::tuple{"api_proxy_fixture", summary, 1956.9},
        std::tuple{"webadmin_static_html", "/remote.html", 4141.0},
    }) {
        const auto rss = rss_kib(gateway_.pid());
        const auto start = std::chrono::steady_clock::now();
        std::array<std::future<std::array<double, 12>>, 4> workers;
        for (auto& worker : workers) {
            worker = std::async(std::launch::async, [this, path] {
                std::array<double, 12> measurements{};
                for (auto& duration : measurements) {
                    const auto begin = std::chrono::steady_clock::now();
                    const auto response = fetch({"GET", path, cookie});
                    require(response.status == 200 && !response.body.empty(), "HTTPS endurance request failed");
                    duration = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - begin).count();
                }
                return measurements;
            });
        }
        std::vector<double> samples;
        for (auto& worker : workers) {
            const auto batch = worker.get();
            samples.insert(samples.end(), batch.begin(), batch.end());
        }
        const auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        std::sort(samples.begin(), samples.end());
        const auto p99 = round_three(samples.back());
        require(p99 < 4000, "HTTPS endurance regression");
        reports[name] = {{"requests", 48}, {"errors", 0}, {"concurrency", 4},
                         {"p50_ms", round_three(samples[23])}, {"p95_ms", round_three(samples[45])},
                         {"p99_ms", p99}, {"successful_rps", round_three(48 / elapsed)},
                         {"apache_rss_before_kib", rss}, {"apache_rss_after_kib", rss_kib(gateway_.pid())},
                         {"stage1_test_duration_p99_ms", baseline}, {"stage1_request_level_baseline_available", false}};
    }
    const auto destination = env("DC24H_VM_REPORT_DIR");
    if (destination.empty()) {
        return;
    }
    const auto sha = env("SOURCE_SHA");
    require(sha.size() == 40 && sha.find_first_not_of("0123456789abcdef") == sha.npos &&
            sha.find_first_not_of('0') != sha.npos, "Exact nonzero source commit SHA required");
    const Json report{{"schema", 1}, {"evidence", "hosted-ubuntu-apache-https-fixture"},
                      {"source_sha", sha}, {"os", "ubuntu-" + os_release_value("VERSION_ID")},
                      {"stage1_run", 45283779224}, {"profiles", reports}, {"production_capacity_claim", false},
                      {"note", "Stage I API/browser figures are test durations, not HTTP request latency. "
                               "No direct numerical regression inference; API backend here is a synthetic fixture."}};
    const auto path = fs::path(destination) / "stage4-https-endurance.json";
    const auto data = report.dump(2) + '\n';
    const Fd file(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644));
    require(file.get() >= 0, "Cannot exclusively create HTTPS endurance report");
    require(::write(file.get(), data.data(), data.size()) == static_cast<ssize_t>(data.size()),
            "Cannot write HTTPS endurance report");
}

void run(const std::string& apache, const fs::path& modules, const fs::path& example, const std::string& openssl) {
    const auto shipped = read_file(example);
    require(shipped.find("Listen 127.0.0.1:8443") != shipped.npos &&
            shipped.find("ProxyRequests Off") != shipped.npos, "Remote gateway template must be local-only");
    const TestDirectory directory("dc24h-remote-apache");
    fs::permissions(directory.path, fs::perms::others_exec, fs::perm_options::add);
    const auto assets = directory.path / "public";
    fs::create_directories(assets / "assets");
    const auto publish = [&](const fs::path& path, std::string_view content) {
        write_private_file(path, content);
        fs::permissions(path, fs::perms::others_read | fs::perms::group_read, fs::perm_options::add);
    };
    publish(assets / "remote.html", "<title>Remote portal fixture</title>");
    publish(assets / "index.html", "LOCAL_PRIVATE_ADMIN_UI");
    publish(assets / "preview.html", "LOCAL_PRIVATE_ADMIN_UI");
    publish(assets / "assets" / "local-test.js", "LOCAL_PRIVATE_ADMIN_UI");
    publish(assets / "assets" / "main-test.js", "LOCAL_PRIVATE_ADMIN_UI");
    publish(assets / "assets" / "remote-test.js", "REMOTE_SAFE_ASSET");
    for (const auto* path : {".env", "secret.ini", "private.key", "api.token", "secret.sql"}) {
        publish(assets / path, private_marker);
    }
    const TlsCredentials credentials{directory.path / "certificate.pem", directory.path / "private.pem"};
    create_loopback_certificate(openssl, credentials.cert, credentials.key, directory.path / "openssl.log",
                                "DNS:localhost,DNS:alternate.invalid");
    ApacheBackend backend(marker);
    const auto inherited = "ProxyRequests On\nProxyPreserveHost On\nProxyAddHeaders On\nTraceEnable On\n"
                           "ProxyPass / http://127.0.0.1:" + std::to_string(backend.port()) + "/inherited-service/\n";
    const ApacheFixture gateway({.executable = apache, .modules = modules, .example = example, .assets = assets,
                                 .tls = credentials, .inherited = inherited, .upstream_port = backend.port(),
                                 .remote = true});
    backend.start();

    const GatewayChecks checks(gateway, backend, credentials.cert);
    checks.allowed_routes();
    checks.stripped_credentials();
    checks.denied_paths();
    checks.denied_metadata();
    checks.body_limits();
    checks.tls_policy();
    checks.hosted_endurance();
}

} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 5, "Expected Apache, its module directory, remote template and OpenSSL");
        require(::signal(SIGPIPE, SIG_IGN) != SIG_ERR, "Cannot ignore SIGPIPE in Apache test harness");
        run(argv[1], argv[2], argv[3], argv[4]);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
