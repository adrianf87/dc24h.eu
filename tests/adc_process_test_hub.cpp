#include "adc_process_test_hub.hpp"
#include "api_support.hpp"
#include "process_test_command.hpp"

#include <arpa/inet.h>
#include <fcntl.h>

#include <cerrno>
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
    auto config = "[network]\nlisten=" + (options.plain ? host + ":0" : "none") + '\n' +
                  (options.adcs ? "adcs_listen=" + host + ':' + std::to_string(options.tls_port) + '\n' : "") +
                  options.network_settings +
                  (options.adcs ? "[tls]\ncertificate=certificate.pem\nprivate_key=private.pem\n" : "") +
                  options.extra_sections;
    if (options.api) {
        const auto token = directory_.path / "admin.token";
        write_private_file(token, secret + '\n');
        config += "[api]\nenabled=on\nsocket=" + api_.string() + "\ntoken_file=" + token.string() + '\n';
    }
    write_private_file(ini_, config);
    if (options.motd) {
        write_private_file(directory_.path / "motd", *options.motd);
    }

    const Fd input(::open("/dev/null", O_RDONLY | O_CLOEXEC));
    const Fd output(::open(output_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    const Fd log(::open(log_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    std::vector<std::string> arguments{binary, "--config", ini_.string()};
    if (options.log_connections) {
        arguments.insert(arguments.end(), {"--log-connections", "on"});
    }
    if (options.log_chat) {
        arguments.insert(arguments.end(), {"--log-chat", *options.log_chat ? "on" : "off"});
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
        if ((!options.plain || std::regex_search(logs, plain, adc)) &&
            (!options.adcs || std::regex_search(logs, secure, adcs)) &&
            (!options.api || logs.find("Local API listening") != logs.npos)) {
            if (options.plain) {
                plain_port_ = parse_port(plain);
            }
            if (options.adcs) {
                tls_port_ = parse_port(secure);
            }
            return;
        }
        std::this_thread::sleep_for(10ms);
    } while (std::chrono::steady_clock::now() < deadline);
    throw std::runtime_error("Fixture listeners did not start");
}

Fd AdcHub::connect_socket(bool encrypted, std::chrono::seconds timeout, const char* ipv4_source) const {
    const auto port = encrypted ? tls_port_ : plain_port_;
    require(port > 0, "Fixture listener is disabled");
    if (ipv6_) {
        require(ipv4_source == nullptr, "IPv4 source requested for IPv6 fixture");
        return connect_endpoint(ipv6_endpoint(port), AF_INET6, timeout);
    }
    return connect_ipv4_loopback(port, timeout, ipv4_source);
}

std::unique_ptr<AdcPeer> AdcHub::connect(bool encrypted, const char* ipv4_source) const {
    return std::make_unique<AdcPeer>(connect_socket(encrypted, 3s, ipv4_source),
                                     encrypted ? &tls_ : nullptr, hostname_.c_str());
}

void AdcHub::select_credentials(const TlsCredentials& credentials) const {
    write_private_file(cert_, read_file(credentials.cert));
    write_private_file(key_, read_file(credentials.key));
}

AdcApiResponse AdcHub::api_request(std::string_view method, std::string_view path, std::string_view token) const {
    auto response = request_api(api_, method, path, token);
    return {response.status, std::move(response.body)};
}

Json AdcHub::status() const {
    const auto response = api_request("GET", "/api/v1/status", secret);
    require(response.status == 200, "Unexpected fixture API status");
    const auto snapshot = Json::parse(response.body, nullptr, false);
    require(snapshot.is_object(), "Invalid JSON status snapshot");
    return snapshot;
}

Json AdcHub::status_after_restart(const std::string& binary) const {
    require(!running(), "Stop the fixture hub before restarting it with the same configuration");
    const TestDirectory directory("dc24h-hub-restart");
    const auto log = directory.path / "hub.log";
    Child restarted({binary, "--config", ini_.string()}, log);
    wait_for([&] {
        require(!restarted.poll(), "Restarted fixture hub exited");
        return read_file(log).find("Core running") != std::string::npos;
    }, 5s, "Restarted fixture hub did not become ready");
    const auto snapshot = status();
    restarted.stop("restarted fixture hub");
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
