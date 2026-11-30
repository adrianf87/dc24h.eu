// Credential-free, read-only HTTPS check through a local SSH tunnel only.
#include "ci_evidence_policy.hpp"
#include <openssl/ssl.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <iostream>
#include <memory>
#include <sstream>

namespace {
constexpr std::array<const char*, 5> routes{
    "/remote.html", "/remote/v1/session", "/remote/v1/summary", "/admin-api", "/index.html"};
struct Socket {
    int fd = -1;
    ~Socket() { if (fd >= 0) ::close(fd); }
};
std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}
void validate_response(const std::string& path, const std::string& headers) {
    std::istringstream stream(headers);
    std::string line;
    ci_tool::require(static_cast<bool>(std::getline(stream, line)), "Missing HTTP status");
    static const std::regex status_pattern(R"(HTTP/1\.[01] ([0-9]{3})(?: .*)?\r?)");
    std::smatch match;
    ci_tool::require(std::regex_match(line, match, status_pattern), "Malformed HTTP status");
    const int status = std::stoi(match[1]);
    const bool expected = path == "/remote.html" ? status == 200 :
                          (path == "/remote/v1/session" || path == "/remote/v1/summary") ?
                          status == 401 : status == 403 || status == 404;
    ci_tool::require(expected, "Unexpected HTTP status on fixed read-only path");
    std::map<std::string, std::string> fields;
    while (std::getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto split = line.find(':');
        ci_tool::require(split != std::string::npos, "Malformed HTTP header");
        auto key = lower(line.substr(0, split));
        auto value = lower(ci_evidence::trim(line.substr(split + 1)));
        fields[key] += "," + value;
    }
    ci_tool::require(fields["cache-control"].find("no-store") != std::string::npos &&
                     fields["x-content-type-options"] == ",nosniff",
                     "Missing no-store or nosniff policy");
    if (path == "/remote.html") {
        const auto media = fields["content-type"].substr(1);
        ci_tool::require(ci_evidence::trim(media.substr(0, media.find(';'))) == "text/html",
                         "Expected HTML portal content type");
    }
}
void check_one(SSL_CTX* context, const std::string& path) {
    Socket socket{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    ci_tool::require(socket.fd >= 0, "Cannot open local HTTPS socket");
    const timeval timeout{4, 0};
    ci_tool::require(::setsockopt(socket.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
                     ::setsockopt(socket.fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
                     "Cannot set HTTPS timeout");
    sockaddr_in loopback{};
    loopback.sin_family = AF_INET;
    loopback.sin_port = htons(8443);
    loopback.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ci_tool::require(::connect(socket.fd, reinterpret_cast<sockaddr*>(&loopback),
                               sizeof(loopback)) == 0, "Local HTTPS tunnel unavailable");
    std::unique_ptr<SSL, decltype(&SSL_free)> ssl(SSL_new(context), SSL_free);
    ci_tool::require(ssl && SSL_set_fd(ssl.get(), socket.fd) == 1 &&
                     SSL_set_tlsext_host_name(ssl.get(), "localhost") == 1 &&
                     SSL_set1_host(ssl.get(), "localhost") == 1 &&
                     SSL_connect(ssl.get()) == 1 &&
                     SSL_get_verify_result(ssl.get()) == X509_V_OK,
                     "TLS certificate or handshake not trusted for localhost");
    const auto request = "GET " + path + " HTTP/1.1\r\nHost: localhost:8443\r\n"
        "Accept: text/html, application/json\r\nConnection: close\r\n\r\n";
    std::size_t sent = 0;
    while (sent < request.size()) {
        const int n = SSL_write(ssl.get(), request.data() + sent,
                                static_cast<int>(request.size() - sent));
        ci_tool::require(n > 0, "Cannot send read-only local HTTPS request");
        sent += static_cast<std::size_t>(n);
    }
    std::string headers;
    std::array<char, 2048> buffer{};
    while (headers.find("\r\n\r\n") == std::string::npos && headers.size() < 16384) {
        const int count = SSL_read(ssl.get(), buffer.data(), buffer.size());
        ci_tool::require(count > 0, "Missing complete HTTPS headers");
        headers.append(buffer.data(), static_cast<std::size_t>(count));
    }
    const auto end = headers.find("\r\n\r\n");
    ci_tool::require(end != std::string::npos && end <= 16384, "Oversized HTTPS response headers");
    validate_response(path, headers.substr(0, end));
}
std::size_t check_endpoints(const std::string& certificate) {
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context(
        SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    ci_tool::require(context != nullptr &&
        SSL_CTX_set_min_proto_version(context.get(), TLS1_2_VERSION) == 1,
        "Cannot create verified HTTPS client");
    SSL_CTX_set_verify(context.get(), SSL_VERIFY_PEER, nullptr);
    ci_tool::require(SSL_CTX_load_verify_locations(context.get(), certificate.c_str(), nullptr) == 1,
                     "Missing deliberately trusted localhost CA/certificate");
    for (const char* path : routes) check_one(context.get(), path);
    return routes.size();
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv, {"--ca-file"});
        const auto& file = args.at("--ca-file");
        if (!ci_tool::fs::is_regular_file(file)) {
            std::cerr << "Pilot denied: trusted HTTPS certificate file missing\n";
            return 2;
        }
        const auto passed = check_endpoints(file);
        std::cout << "Pilot preflight passed: " << passed
                  << " HTTPS/loopback/read-only boundary checks\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Pilot denied: HTTPS trust or read-only boundary check failed\n";
        return 1;
    }
}
