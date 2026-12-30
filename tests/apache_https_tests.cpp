#include "apache_https_fixture.hpp"

#include <openssl/err.h>

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <signal.h>
#include <sys/socket.h>

#include <array>
#include <iostream>
#include <system_error>

namespace {
using namespace process_test;

constexpr std::string_view preview =
    "<!doctype html><html data-webadmin-mode=\"static-preview\">"
    "<title>dc24h.eu</title><h1>Static preview fixture</h1></html>\n";
constexpr std::string_view secret = "PRIVATE_FIXTURE_NOT_FOR_HTTP";

bool ipv6_available() {
    try {
        const auto socket = reserve_apache_port(true);
        return true;
    } catch (const std::system_error&) {
        return false;
    }
}

std::string non_loopback_source() {
    ifaddrs* interfaces = nullptr;
    if (::getifaddrs(&interfaces) != 0) {
        return {};
    }
    const std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> cleanup(interfaces, freeifaddrs);
    for (auto* entry = interfaces; entry != nullptr; entry = entry->ifa_next) {
        if (entry->ifa_addr == nullptr || entry->ifa_addr->sa_family != AF_INET ||
            (entry->ifa_flags & IFF_UP) == 0 || (entry->ifa_flags & IFF_LOOPBACK) != 0) {
            continue;
        }
        const auto* address = reinterpret_cast<const sockaddr_in*>(entry->ifa_addr);
        std::array<char, INET_ADDRSTRLEN> text{};
        if (::inet_ntop(AF_INET, &address->sin_addr, text.data(), text.size()) != nullptr) {
            return text.data();
        }
    }
    return {};
}

void expect_network(bool available, bool required, std::string_view description) {
    if (!available) {
        require(!required, description);
        std::cout << "Skipped: " << description << '\n';
    }
}

void write_asset(const fs::path& path, std::string_view content) {
    write_private_file(path, content);
    fs::permissions(path, fs::perms::group_read | fs::perms::others_read, fs::perm_options::add);
}

std::string prepare_assets(const fs::path& assets) {
    const auto root = assets.parent_path();
    const auto external = root / "external";
    fs::permissions(root, fs::perms::group_exec | fs::perms::others_exec, fs::perm_options::add);
    fs::create_directories(assets / "assets");
    fs::create_directory(external);
    write_asset(assets / "preview.html", preview);
    write_asset(assets / "assets/panel.js", R"(export const project = "dc24h.eu";)" "\n");
    write_asset(assets / "assets/panel.css", "body { color: black; }\n");
    for (const auto* name : {"index.html", "remote.html", ".env", "secret", "assets/private.PEM.js",
                             "assets/admin.token.js", "assets/denied.js"}) {
        write_asset(assets / name, secret);
    }
    write_asset(external / "sample.js", secret);
    fs::create_symlink(external / "sample.js", assets / "assets/symlink.js");
    return "DirectoryIndex index.html\n<Directory \"" + root.string() + "\">\n"
           "    Options SymLinksIfOwnerMatch\n</Directory>\n"
           "Alias \"/icons/\" \"" + external.string() + "/\"\n"
           "Alias \"/assets/alias.js\" \"" + (external / "sample.js").string() + "\"\n"
           "<Directory \"" + external.string() + "\">\n    Require all granted\n</Directory>\n"
           "<Files \"denied.js\">\n    Require all denied\n</Files>\n";
}

TlsCredentials fullchain(const TlsCredentials& leaf, const TlsCredentials& issuer) {
    const auto path = leaf.cert.parent_path() / "fullchain.pem";
    write_private_file(path, read_file(leaf.cert) + read_file(issuer.cert));
    return {path, leaf.key};
}

void check_preview(unsigned port, const fs::path& ca = {}) {
    const auto get = [&](std::string_view path) { return apache_request(port, {.path = path}, ca); };
    struct Asset { std::string_view path, mime, content; };
    for (const auto& asset : {Asset{"/", "text/html", preview}, Asset{"/preview.html", "text/html", preview},
                              Asset{"/assets/panel.js", "application/javascript", "dc24h.eu"},
                              Asset{"/assets/panel.css", "text/css", "color: black"}}) {
        const auto result = get(asset.path);
        require(result.status == 200 && result.header("Content-Type").starts_with(asset.mime) &&
                result.body.find(asset.content) != result.body.npos, "Unexpected static resource: " + std::string(asset.path));
        if (asset.mime == "text/html") {
            require(result.header("Cache-Control") == "no-cache", "Preview HTML is missing Cache-Control");
        }
    }
    for (const auto& [path, status] : {std::pair{"/", 200}, {"/admin-api/v1/status", 403}, {"/assets/missing.js", 404}}) {
        const auto result = get(path);
        const auto csp = result.header("Content-Security-Policy");
        require(result.status == status && result.header("Strict-Transport-Security") == (ca.empty() ? "" : "max-age=300") &&
                csp.find("frame-ancestors 'none'") != csp.npos && csp.find("form-action 'none'") != csp.npos &&
                result.header("Permissions-Policy").find("camera=()") != csp.npos &&
                result.header("X-Content-Type-Options") == "nosniff" && result.header("Referrer-Policy") == "no-referrer" &&
                result.header("X-Frame-Options") == "DENY", "Unexpected preview response: " + std::string(path));
    }
    for (const auto* path : {"/admin-api", "/admin-api/v1/status", "/api/v1/health", "/.env", "/secret",
                             "/assets/private.PEM.js", "/assets/admin.token.js", "/assets/denied.js", "/index.html",
                             "/remote.html", "/assets/", "/assets/symlink.js", "/assets/alias.js", "/icons/sample.js"}) {
        const auto result = get(path);
        require(result.status == 403 && result.body.find(secret) == result.body.npos,
                "Unexpected result for private path: " + std::string(path));
    }
}

void check_https(const ApacheFixture& server, const fs::path& ca, bool ipv6, const std::string& source) {
    for (const auto* host : {apache_hostname, "untrusted.example"}) {
        const auto result = apache_request(server.http_port(), {.path = "/assets/panel.js?sample=1", .headers = {{"Host", host}}});
        require(result.status == 301 && result.header("Location") ==
                "https://dc24h.eu:" + std::to_string(server.https_port()) + "/assets/panel.js?sample=1" &&
                result.header("Strict-Transport-Security").empty(), "HTTP redirect did not use the canonical host");
    }
    check_preview(server.https_port(), ca);
    if (!source.empty()) {
        for (const auto* path : {"/", "/assets/panel.js", "/assets/alias.js", "/icons/sample.js"}) {
            const auto response = apache_request(server.https_port(), {.path = path}, ca, false, source);
            require(response.status == 403, "Apache accepted non-loopback source: " + std::string(path));
        }
    }
    if (ipv6) {
        const auto response = apache_request(server.https_port(), {}, ca, true);
        require(response.status == 200 && response.body == preview, "IPv6 HTTPS preview failed");
    }
}

void check_cipher(unsigned port, const fs::path& ca, int version, const char* cipher, bool accepted) {
    const auto context = trust_loopback_certificate(ca);
    require(SSL_CTX_set_min_proto_version(context.get(), version) == 1 &&
            SSL_CTX_set_max_proto_version(context.get(), version) == 1, "Cannot configure cipher probe protocol");
    SSL_CTX_set_security_level(context.get(), 0);
    const auto configured = version == TLS1_2_VERSION ? SSL_CTX_set_cipher_list(context.get(), cipher)
                                                      : SSL_CTX_set_ciphersuites(context.get(), cipher);
    require(configured == 1, "Cannot configure offered cipher: " + std::string(cipher));
    const auto socket = connect_apache(port);
    const auto peer = apache_tls_session(context, socket);
    ERR_clear_error();
    const auto connected = SSL_connect(peer.get());
    if (accepted) {
        require(connected == 1 && SSL_version(peer.get()) == version &&
                std::string_view(SSL_get_cipher_name(peer.get())) == cipher && SSL_get_verify_result(peer.get()) == X509_V_OK,
                "Allowed TLS cipher failed: " + std::string(cipher));
    } else {
        require(connected != 1 && ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE,
                "Forbidden TLS cipher was not refused: " + std::string(cipher));
    }
}

void check_ciphers(unsigned port, const fs::path& ca, bool ecdsa) {
    const std::string suite = ecdsa ? "ECDHE-ECDSA-" : "ECDHE-RSA-";
    for (const auto* cipher : {"AES128-GCM-SHA256", "AES256-GCM-SHA384", "CHACHA20-POLY1305"}) {
        check_cipher(port, ca, TLS1_2_VERSION, (suite + cipher).c_str(), true);
    }
    check_cipher(port, ca, TLS1_2_VERSION, (suite + "AES128-SHA256").c_str(), false);
    if (ecdsa) {
        check_cipher(port, ca, TLS1_2_VERSION, "ECDHE-ECDSA-AES128-CCM", false);
    } else {
        check_cipher(port, ca, TLS1_2_VERSION, "AES128-GCM-SHA256", false);
        check_cipher(port, ca, TLS1_2_VERSION, "DHE-RSA-AES128-GCM-SHA256", false);
    }
    for (const auto* cipher : {"TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"}) {
        check_cipher(port, ca, TLS1_3_VERSION, cipher, true);
    }
    for (const auto* cipher : {"TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_8_SHA256"}) {
        check_cipher(port, ca, TLS1_3_VERSION, cipher, false);
    }
}

void check_legacy_tls(unsigned port, const fs::path& ca) {
    const auto context = trust_loopback_certificate(ca);
    require(SSL_CTX_set_cipher_list(context.get(), "ALL:@SECLEVEL=0") == 1, "Cannot configure legacy TLS probe");
    for (int version : {TLS1_VERSION, TLS1_1_VERSION}) {
        require(SSL_CTX_set_min_proto_version(context.get(), version) == 1 &&
                SSL_CTX_set_max_proto_version(context.get(), version) == 1, "Cannot select legacy TLS version");
        const auto socket = connect_apache(port);
        const auto peer = apache_tls_session(context, socket);
        ERR_clear_error();
        require(SSL_connect(peer.get()) != 1 && ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_TLSV1_ALERT_PROTOCOL_VERSION,
                "Apache did not reject legacy TLS with a protocol version alert");
    }
}

void expect_verification_failure(unsigned port, const fs::path& ca, long error, const char* hostname = apache_hostname) {
    const auto context = ca.empty() ? TlsContext(SSL_CTX_new(TLS_client_method()), SSL_CTX_free)
                                    : trust_loopback_certificate(ca);
    require(context != nullptr, "Cannot create certificate probe context");
    SSL_CTX_set_verify(context.get(), SSL_VERIFY_PEER, nullptr);
    const auto socket = connect_apache(port);
    const auto peer = apache_tls_session(context, socket, hostname);
    require(SSL_connect(peer.get()) != 1 && SSL_get_verify_result(peer.get()) == error,
            "Unexpected certificate verification status for " + std::string(hostname) +
            " (expected " + X509_verify_cert_error_string(error) + ')');
}

void expect_startup_failure(ApacheOptions options, const TlsCredentials& invalid, bool syntax) {
    options.tls = invalid;
    try {
        const ApacheFixture server(options);
    } catch (const std::runtime_error& error) {
        const std::string_view message(error.what());
        require(syntax ? message.find("syntax check failed") != message.npos
                       : message.find("do not match") != message.npos || message.find("mismatch") != message.npos,
                "Unexpected startup failure: " + std::string(message));
        return;
    }
    throw std::runtime_error("Apache started with invalid certificates");
}

void run(const std::string& apache, const fs::path& modules, const fs::path& http_template, const fs::path& https_template,
         const std::string& openssl, bool require_network) {
    const TestDirectory directory("dc24h-apache-https");
    const auto assets = directory.path / "webadmin assets";
    const auto inherited = prepare_assets(assets);
    {
        const ApacheFixture server({apache, modules, http_template, assets, {}, false, inherited});
        check_preview(server.http_port());
    }
    const TlsTestCredentials fixture(openssl, directory.path);
    const auto ca = fixture.authority("root", "WebAdmin test CA");
    const auto issuer = fixture.issue("issuer", ca, "WebAdmin test issuer",
                                     "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n");
    const auto rsa = fixture.server("rsa", issuer, apache_hostname);
    const auto rsa_chain = fullchain(rsa, issuer);
    const bool ipv6 = ipv6_available();
    const auto source = non_loopback_source();
    expect_network(ipv6, require_network, "IPv6 loopback is unavailable");
    expect_network(!source.empty(), require_network, "No non-loopback IPv4 source address is available");

    ApacheOptions options{apache, modules, https_template, assets, rsa_chain, ipv6, inherited};
    {
        const ApacheFixture server(options);
        check_https(server, ca.cert, ipv6, source);
        check_ciphers(server.https_port(), ca.cert, false);
        check_legacy_tls(server.https_port(), ca.cert);
        expect_verification_failure(server.https_port(), {}, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
        expect_verification_failure(server.https_port(), ca.cert, X509_V_ERR_HOSTNAME_MISMATCH, "wrong.invalid");
    }

    options.ipv6 = false;
    const auto ecdsa = fixture.server("ecdsa", issuer, apache_hostname, true);
    const auto expired = fixture.server("expired", issuer, apache_hostname, false, process_test::CertificateValidity::expired);
    options.tls = fullchain(ecdsa, issuer);
    {
        const ApacheFixture server(options);
        check_ciphers(server.https_port(), ca.cert, true);
    }
    options.tls = fullchain(expired, issuer);
    {
        const ApacheFixture server(options);
        expect_verification_failure(server.https_port(), ca.cert, X509_V_ERR_CERT_HAS_EXPIRED);
    }
    options.tls = rsa;
    {
        const ApacheFixture server(options);
        expect_verification_failure(server.https_port(), ca.cert, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
    }
    const auto missing = directory.path / "absent.pem";
    expect_startup_failure(options, {missing, rsa.key}, true);
    expect_startup_failure(options, {rsa_chain.cert, missing}, true);
    expect_startup_failure(options, {rsa_chain.cert, ecdsa.key}, false);

    const auto competing = reserve_apache_port();
    require(::listen(competing.get(), 4) == 0, "Cannot listen on competing test port");
    options.tls = rsa_chain;
    options.first_http_port = socket_port(competing);
    const ApacheFixture retry(options);
    require(retry.http_port() != options.first_http_port, "Apache fixture failed to retry competing bind");
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 6 || (argc == 7 && std::string_view(argv[6]) == "--require-network"),
                "Expected Apache, its module directory, HTTP and HTTPS templates, OpenSSL and optional --require-network");
        ::signal(SIGPIPE, SIG_IGN);
        run(argv[1], argv[2], argv[3], argv[4], argv[5], argc == 7);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
