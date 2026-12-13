#include "adc_process_test_hub.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/un.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <regex>
#include <thread>

namespace process_test {
using Json = nlohmann::json;

namespace {

sockaddr_in6 ipv6_endpoint(unsigned port) {
    sockaddr_in6 endpoint{};
    endpoint.sin6_family = AF_INET6;
    endpoint.sin6_port = htons(static_cast<std::uint16_t>(port));
    endpoint.sin6_addr = in6addr_loopback;
    return endpoint;
}

Fd connect_endpoint(const auto& endpoint, int family, std::chrono::seconds limit) {
    Fd socket(::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0));
    require(socket.get() >= 0, "Cannot open loopback fixture socket");
    const timeval timeout{limit.count(), 0};
    require(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
            ::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
            "Cannot set fixture socket timeouts");
    require(::connect(socket.get(), reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) == 0,
            "Cannot connect to fixture socket");
    return socket;
}

unsigned parse_port(const std::smatch& match) {
    const auto port = std::stoul(match[1].str());
    require(port > 0 && port <= 65535, "Invalid loopback listener port");
    return static_cast<unsigned>(port);
}

} // namespace

bool ipv6_loopback_available() {
    const Fd probe(::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (probe.get() >= 0) {
        const auto endpoint = ipv6_endpoint(0);
        if (::bind(probe.get(), reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) == 0) {
            return true;
        }
    }
    require(errno == EADDRNOTAVAIL || errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT,
            "Unexpected failure probing IPv6 loopback");
    return false;
}

bool ipv6_loopback_required() {
    const auto* strict = std::getenv("DC24H_REQUIRE_IPV6_LOOPBACK");
    return strict != nullptr && std::string_view(strict) == "1";
}

void expect_line(AdcPeer& peer, std::string_view expected, std::source_location where) {
    require(peer.line() == expected, "Unexpected ADC reply (expected " + std::string(expected.substr(0, 4)) + ')', where);
}

void expect_prefix(AdcPeer& peer, std::string_view expected, std::source_location where) {
    require(peer.line().starts_with(expected), "Unexpected ADC reply prefix: " + std::string(expected), where);
}

void expect_private_values_absent(std::string_view text, std::initializer_list<std::string_view> values,
                                  std::source_location where) {
    for (const auto value : values) {
        require(text.find(value) == text.npos, "Private data appeared in fixture output", where);
    }
}

void expect_transfer_statistics(const Json& snapshot, const Json& nonzero, std::source_location where) {
    Json expected = {{"peer_protocol_unsupported", 0}, {"peer_connection_failed", 0}};
    for (const std::string kind : {"ctm_", "rcm_"}) {
        for (const auto field : {"received", "routed", "rejected", "rate_limited", "recipient_limited", "errors",
                                 "queued", "refused", "canceled", "queue_errors"}) {
            expected[kind + field] = 0;
        }
    }
    expected.update(nonzero);
    require(snapshot.at("transfers").at("statistics") == expected, "Unexpected transfer statistics", where);
}

AdcHub::AdcHub(const std::string& binary, const std::string& openssl, std::string_view prefix, AdcHubOptions options)
    : secret(options.api ? random_token() : std::string{}), directory_(prefix), ipv6_(options.ipv6),
      hostname_(options.reload_tls ? options.reload_tls->hostname : "localhost"), tls_(nullptr, SSL_CTX_free) {
    std::vector<std::string> environment;
    if (options.reload_tls) {
        select_credentials(options.reload_tls->initial);
        tls_ = trust_loopback_certificate(options.reload_tls->trust);
        environment = {"DC24H_TLS_RELOAD_HOSTNAME=" + hostname_,
                       "SSL_CERT_FILE=" + options.reload_tls->trust.string()};
    } else {
        create_loopback_certificate(openssl, cert_, key_, directory_.path / "openssl.log", options.subject_alt_names);
        tls_ = trust_loopback_certificate(cert_);
    }
    if (!options.strict_tls_eof) {
        SSL_CTX_set_options(tls_.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);
    }

    const std::string host = ipv6_ ? "[::1]" : "127.0.0.1";
    const auto ini = directory_.path / "hub.ini";
    auto config = "[network]\nlisten=" + (options.plain ? host + ":0" : "none") +
                  "\nadcs_listen=" + host + ':' + std::to_string(options.tls_port) + '\n' +
                  options.network_settings + "[tls]\ncertificate=certificate.pem\nprivate_key=private.pem\n" +
                  options.extra_sections;
    if (options.api) {
        const auto token = directory_.path / "admin.token";
        write_private_file(token, secret + '\n');
        config += "[api]\nenabled=on\nsocket=" + api_.string() + "\ntoken_file=" + token.string() + '\n';
    }
    write_private_file(ini, config);

    const Fd input(::open("/dev/null", O_RDONLY | O_CLOEXEC));
    const Fd output(::open(output_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    const Fd log(::open(log_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    std::vector<std::string> arguments{binary, "--config", ini.string()};
    if (options.log_connections) {
        arguments.insert(arguments.end(), {"--log-connections", "on"});
    }
    if (options.log_chat) {
        arguments.insert(arguments.end(), {"--log-chat", "on"});
    }
    child_ = std::make_unique<Child>(std::move(arguments), input.get(), output.get(), log.get(), environment);

    const std::string escaped_host = ipv6_ ? R"(\[::1\])" : R"(127\.0\.0\.1)";
    const std::regex adc("Network listening on " + escaped_host + ":([0-9]+)\n");
    const std::regex adcs("ADCS listening on " + escaped_host + ":([0-9]+)\n");
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    do {
        require(!child_->poll(), "Fixture hub exited during startup");
        const auto logs = read_file(log_);
        std::smatch plain, secure;
        if ((!options.plain || std::regex_search(logs, plain, adc)) && std::regex_search(logs, secure, adcs) &&
            (!options.api || logs.find("Local API listening") != logs.npos)) {
            if (options.plain) {
                plain_port_ = parse_port(plain);
            }
            tls_port_ = parse_port(secure);
            return;
        }
        std::this_thread::sleep_for(10ms);
    } while (std::chrono::steady_clock::now() < deadline);
    throw std::runtime_error("Fixture listeners did not start");
}

Fd AdcHub::connect_socket(bool encrypted, std::chrono::seconds timeout) const {
    const auto port = encrypted ? tls_port_ : plain_port_;
    require(port > 0, "Fixture listener is disabled");
    if (ipv6_) {
        return connect_endpoint(ipv6_endpoint(port), AF_INET6, timeout);
    }
    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    endpoint.sin_port = htons(static_cast<std::uint16_t>(port));
    endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return connect_endpoint(endpoint, AF_INET, timeout);
}

std::unique_ptr<AdcPeer> AdcHub::connect(bool encrypted) const {
    return std::make_unique<AdcPeer>(connect_socket(encrypted), encrypted ? &tls_ : nullptr, hostname_.c_str());
}

void AdcHub::select_credentials(const TlsCredentials& credentials) const {
    write_private_file(cert_, read_file(credentials.cert));
    write_private_file(key_, read_file(credentials.key));
}

AdcApiResponse AdcHub::api_request(std::string_view method, std::string_view path, std::string_view token) const {
    sockaddr_un endpoint{};
    endpoint.sun_family = AF_UNIX;
    require(api_.native().size() < sizeof(endpoint.sun_path), "Fixture API socket path is too long");
    std::memcpy(endpoint.sun_path, api_.c_str(), api_.native().size() + 1);
    const auto socket = connect_endpoint(endpoint, AF_UNIX, 3s);
    send_all(socket.get(), std::string(method) + " " + std::string(path) +
             " HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer " + std::string(token) +
             "\r\nConnection: close\r\n\r\n");

    std::string response;
    std::array<char, 4096> buffer{};
    for (;;) {
        const auto size = ::recv(socket.get(), buffer.data(), buffer.size(), 0);
        if (size < 0 && errno == EINTR) {
            continue;
        }
        require(size >= 0, "Fixture API read failed or timed out");
        if (size == 0) {
            break;
        }
        response.append(buffer.data(), static_cast<std::size_t>(size));
        require(response.size() <= 1024 * 1024, "Fixture API response exceeded its bound");
    }
    const auto body = response.find("\r\n\r\n");
    require(response.starts_with("HTTP/1.1 ") && body != response.npos && response.size() > 12 &&
            response[12] == ' ', "Invalid fixture API response");
    return {static_cast<unsigned>(std::stoul(response.substr(9, 3))), response.substr(body + 4)};
}

Json AdcHub::status() const {
    const auto response = api_request("GET", "/api/v1/status", secret);
    require(response.status == 200, "Unexpected fixture API status");
    const auto snapshot = Json::parse(response.body, nullptr, false);
    require(snapshot.is_object(), "Invalid JSON status snapshot");
    return snapshot;
}

std::string AdcHub::stop(int signal_number) {
    const auto start = std::chrono::steady_clock::now();
    child_->signal(signal_number, "fixture hub");
    require(child_->wait(2s, "fixture hub shutdown") == 0, "Fixture hub shutdown failed");
    require(std::chrono::steady_clock::now() - start < 2s, "Fixture hub shutdown exceeded two seconds");
    require(read_file(output_).empty(), "Fixture hub wrote to stdout");
    const auto logs = read_file(log_);
    const auto stopped = logs.find("Core stopped");
    require(stopped != logs.npos && logs.find("Core stopped", stopped + 1) == logs.npos,
            "Expected one core shutdown");
    require(logs.find("Network stopped; all TCP sockets closed") != logs.npos, "Missing network shutdown");
    return logs;
}

} // namespace process_test
