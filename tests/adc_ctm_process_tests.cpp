#include "adc_process_test_peer.hpp"

#include <nlohmann/json.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/un.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <iostream>
#include <regex>
#include <thread>

namespace {
using namespace process_test;
using Json = nlohmann::json;

sockaddr_in6 ipv6_endpoint(unsigned port) {
    sockaddr_in6 endpoint{};
    endpoint.sin6_family = AF_INET6;
    endpoint.sin6_port = htons(static_cast<std::uint16_t>(port));
    endpoint.sin6_addr = in6addr_loopback;
    return endpoint;
}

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

Fd connect_socket(const auto& endpoint, int family) {
    Fd socket(::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0));
    require(socket.get() >= 0, "Cannot open loopback fixture socket");
    const timeval timeout{3, 0};
    require(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
            ::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
            "Cannot set fixture socket timeouts");
    require(::connect(socket.get(), reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) == 0,
            "Cannot connect to fixture socket");
    return socket;
}

void expect_line(AdcPeer& peer, std::string_view expected,
                 std::source_location where = std::source_location::current()) {
    require(peer.line() == expected, "Unexpected ADC reply", where);
}

void expect_prefix(AdcPeer& peer, std::string_view expected,
                   std::source_location where = std::source_location::current()) {
    require(peer.line().starts_with(expected), "Unexpected ADC reply prefix", where);
}

class Hub {
public:
    Hub(const std::string& binary, const std::string& openssl, bool ipv6) : ipv6_(ipv6) {
        const auto ini = directory_.path / "hub.ini";
        const auto token = directory_.path / "admin.token";
        const auto cert = directory_.path / "certificate.pem";
        create_loopback_certificate(openssl, cert, directory_.path / "private.pem", directory_.path / "openssl.log");
        tls_ = trust_loopback_certificate(cert);
        // Match the client behavior on a hub-initiated transport close without close_notify.
        SSL_CTX_set_options(tls_.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);

        const std::string host = ipv6 ? "[::1]" : "127.0.0.1";
        write_private_file(token, secret + '\n');
        write_private_file(ini, "[network]\nlisten=" + host + ":0\nadcs_listen=" + host +
                                ":0\n[tls]\ncertificate=certificate.pem\nprivate_key=private.pem\n"
                                "[api]\nenabled=on\nsocket=" + api_.string() + "\ntoken_file=" + token.string() + '\n');
        const Fd input(::open("/dev/null", O_RDONLY | O_CLOEXEC));
        const Fd output(::open(output_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        const Fd log(::open(log_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        child_ = std::make_unique<Child>(
            std::vector<std::string>{binary, "--config", ini.string(), "--log-connections", "on", "--log-chat", "on"},
            input.get(), output.get(), log.get());

        const std::string escaped_host = ipv6 ? R"(\[::1\])" : R"(127\.0\.0\.1)";
        const std::regex adc("Network listening on " + escaped_host + ":([0-9]+)\n");
        const std::regex adcs("ADCS listening on " + escaped_host + ":([0-9]+)\n");
        const auto deadline = std::chrono::steady_clock::now() + 5s;
        do {
            require(!child_->poll(), "Fixture hub exited during startup");
            const auto logs = read_file(log_);
            std::smatch plain, secure;
            if (std::regex_search(logs, plain, adc) && std::regex_search(logs, secure, adcs) &&
                logs.find("Local API listening") != logs.npos) {
                plain_port_ = parse_port(plain);
                tls_port_ = parse_port(secure);
                return;
            }
            std::this_thread::sleep_for(10ms);
        } while (std::chrono::steady_clock::now() < deadline);
        throw std::runtime_error("ADC, ADCS or local API listener did not start");
    }

    std::unique_ptr<AdcPeer> connect(bool encrypted) const {
        const auto port = encrypted ? tls_port_ : plain_port_;
        const auto* context = encrypted ? &tls_ : nullptr;
        if (ipv6_) {
            return std::make_unique<AdcPeer>(connect_socket(ipv6_endpoint(port), AF_INET6), context);
        }
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_port = htons(static_cast<std::uint16_t>(port));
        endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        return std::make_unique<AdcPeer>(connect_socket(endpoint, AF_INET), context);
    }

    Json status() const {
        sockaddr_un endpoint{};
        endpoint.sun_family = AF_UNIX;
        require(api_.native().size() < sizeof(endpoint.sun_path), "Fixture API socket path is too long");
        std::memcpy(endpoint.sun_path, api_.c_str(), api_.native().size() + 1);
        const auto socket = connect_socket(endpoint, AF_UNIX);
        send_all(socket.get(), "GET /api/v1/status HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer " + secret + "\r\n\r\n");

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
        require(response.starts_with("HTTP/1.1 200 ") && body != response.npos, "Unexpected fixture API response");
        const auto snapshot = Json::parse(std::string_view(response).substr(body + 4), nullptr, false);
        require(snapshot.is_object(), "Invalid JSON status snapshot");
        return snapshot;
    }

    std::string stop() {
        const auto start = std::chrono::steady_clock::now();
        child_->signal(SIGTERM, "CTM fixture hub");
        require(child_->wait(2s, "CTM fixture hub shutdown") == 0, "Fixture hub shutdown failed");
        require(std::chrono::steady_clock::now() - start < 2s, "Fixture hub shutdown exceeded two seconds");
        require(read_file(output_).empty(), "Fixture hub wrote to stdout");
        const auto logs = read_file(log_);
        const auto stopped = logs.find("Core stopped");
        require(stopped != logs.npos && logs.find("Core stopped", stopped + 1) == logs.npos,
                "Expected one core shutdown");
        require(logs.find("Network stopped; all TCP sockets closed") != logs.npos, "Missing network shutdown");
        return logs;
    }

    const std::string secret = random_token();

private:
    static unsigned parse_port(const std::smatch& match) {
        const auto port = std::stoul(match[1].str());
        require(port > 0 && port <= 65535, "Invalid loopback listener port");
        return static_cast<unsigned>(port);
    }

    const TestDirectory directory_{"dc24h-ctm"};
    const fs::path api_ = directory_.path / "admin.sock";
    const fs::path output_ = directory_.path / "hub.out";
    const fs::path log_ = directory_.path / "hub.log";
    const bool ipv6_;
    TlsContext tls_{nullptr, SSL_CTX_free};
    std::unique_ptr<Child> child_;
    unsigned plain_port_ = 0;
    unsigned tls_port_ = 0;
};

void check_statistics(const Json& snapshot) {
    const auto& statistics = snapshot.at("transfers").at("statistics");
    const Json expected = {
        {"ctm_received", 14}, {"ctm_routed", 3}, {"ctm_rejected", 11}, {"ctm_rate_limited", 0},
        {"ctm_recipient_limited", 0}, {"ctm_errors", 0}, {"ctm_queued", 4}, {"ctm_refused", 0},
        {"ctm_canceled", 0}, {"ctm_queue_errors", 0},
        {"rcm_received", 1}, {"rcm_routed", 0}, {"rcm_rejected", 1}, {"rcm_rate_limited", 0},
        {"rcm_recipient_limited", 0}, {"rcm_errors", 0}, {"rcm_queued", 0}, {"rcm_refused", 0},
        {"rcm_canceled", 0}, {"rcm_queue_errors", 0},
        {"peer_protocol_unsupported", 0}, {"peer_connection_failed", 0}
    };
    require(statistics == expected, "Unexpected transfer statistics");
}

void check_privacy(std::string_view text, std::string_view secret, std::string_view message) {
    require(text.find("CtmSecret") == text.npos && text.find("opaque") == text.npos &&
            text.find(secret) == text.npos, message);
}

void routing_recovery_and_privacy(const std::string& binary, const std::string& openssl, bool ipv6, bool encrypted) {
    Hub hub(binary, openssl, ipv6);
    auto login = [&](unsigned seed, std::initializer_list<AdcPeer*> observers) {
        auto peer = hub.connect(encrypted);
        peer->login("CtmUser" + std::to_string(seed), seed, {.ipv6 = ipv6});
        for (auto* observer : observers) {
            expect_prefix(*observer, "BINF " + peer->sid + ' ');
        }
        return peer;
    };
    auto source = login(1, {});
    auto target = login(2, {source.get()});
    auto other = login(3, {source.get(), target.get()});
    const auto before = hub.status();

    auto expect_broadcast = [&](const std::string& frame) {
        for (auto* peer : {source.get(), target.get(), other.get()}) {
            expect_line(*peer, frame);
        }
    };
    // A broadcast after each request detects extra frames delivered to any peer.
    auto fence = [&] {
        const auto frame = "BSTA " + other->sid + " 000 CtmFence";
        other->send(frame);
        expect_broadcast(frame);
    };
    auto update = [&](const std::string& feature) {
        const auto frame = "BINF " + source->sid + " SU" + feature + (ipv6 ? '6' : '4');
        source->send(frame);
        expect_broadcast(frame);
    };
    struct Ctm {
        std::string kind = "DCTM";
        std::string protocol = "ADC/1.0";
        std::string port = "01515";
        std::string token = R"(CtmSecret\stoken)";
        std::string recipient{};
    };
    auto ctm = [&](const Ctm& frame = {}) {
        return frame.kind + ' ' + source->sid + ' ' + (frame.recipient.empty() ? target->sid : frame.recipient) +
               ' ' + frame.protocol + ' ' + frame.port + ' ' + frame.token;
    };

    source->send(ctm());
    expect_line(*source, R"(ISTA 100 CTM\ssender\sis\snot\sTCP\sactive FCDCTM)");
    fence();
    update("UDP");
    source->send(ctm());
    expect_prefix(*source, R"(ISTA 100 CTM\ssender)");
    fence();
    update("TCP");
    for (const auto& frame : {ctm(), ctm({.kind = "ECTM", .protocol = "ADCS/1.0"}), ctm({.protocol = "future/1.0"})}) {
        const auto wire = frame + " XXopaque XXagain";
        const auto fragmented = wire + '\n';
        for (const char& byte : fragmented) {
            source->write(std::string_view(&byte, 1));
        }
        expect_line(*target, wire);
        if (wire.starts_with("ECTM ")) {
            expect_line(*source, wire);
        }
        fence();
    }
    const std::array invalid = {
        ctm({.port = "0"}),
        ctm({.port = "65536"}),
        ctm({.token = std::string(129, 'T')}),
        ctm({.protocol = R"(bad\sprotocol)"}),
        ctm() + " XX" + std::string(2048, 'x'),
        "BCTM " + source->sid + " ADC/1.0 1515 CtmSecret",
        "FCTM " + source->sid + " +TCP4 ADC/1.0 1515 CtmSecret",
        ctm({.recipient = source->sid})
    };
    for (const auto& wire : invalid) {
        source->send(wire);
        expect_prefix(*source, R"(ISTA 100 Invalid\sconnection\srequest FC)");
        fence();
    }
    source->send(ctm({.kind = "ECTM", .recipient = "ZZZZ"}));
    expect_line(*source, R"(ISTA 140 CTM\srecipient\sunavailable FCECTM)");
    fence();
    source->send("DRCM " + source->sid + ' ' + target->sid + " ADC/1.0 CtmSecret");
    expect_line(*source, R"(ISTA 100 RCM\srequires\spassive\ssender\sand\sactive\srecipient FCDRCM)");
    fence();

    const auto after = hub.status();
    require(after.at("chat") == before.at("chat"), "CTM changed chat statistics");
    require(after.at("search") == before.at("search"), "CTM changed search statistics");
    check_statistics(after);
    check_privacy(after.dump(), hub.secret, "Status snapshot exposed private CTM or API data");

    const auto old_sid = target->sid;
    target.reset();
    expect_line(*source, "IQUI " + old_sid);
    expect_line(*other, "IQUI " + old_sid);
    target = login(4, {source.get(), other.get()});
    require(target->sid != old_sid, "Reconnected peer reused its old SID");
    source->send(ctm({.recipient = old_sid}));
    expect_prefix(*source, "ISTA 140 ");
    fence();
    const auto recovered = ctm();
    source->send(recovered);
    expect_line(*target, recovered);
    fence();

    auto waiting = hub.connect(encrypted);
    waiting->handshake();
    waiting->send("DCTM " + waiting->sid + ' ' + target->sid + " ADC/1.0 1515 CtmSecret");
    require(waiting->drain_until_closed().starts_with("ISTA 244 "), "Expected login-stage CTM rejection");
    source->send("DCTM " + target->sid + ' ' + other->sid + " ADC/1.0 1515 CtmSecret");
    require(source->drain_until_closed().starts_with("ISTA 240 "), "Expected spoofed CTM sender rejection");
    for (auto* peer : {target.get(), other.get()}) {
        expect_line(*peer, "IQUI " + source->sid);
    }
    const auto chat = "BMSG " + target->sid + " CtmRecoveryChat";
    target->send(chat);
    expect_line(*target, chat);
    expect_line(*other, chat);
    check_privacy(hub.stop(), hub.secret, "Hub logs exposed private CTM or API data");
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 3, "Expected the hub and OpenSSL executables");
        ::signal(SIGPIPE, SIG_IGN);
        const bool has_ipv6 = ipv6_loopback_available();
        if (!has_ipv6) {
            const auto* strict = std::getenv("DC24H_REQUIRE_IPV6_LOOPBACK");
            require(strict == nullptr || std::string_view(strict) != "1",
                    "IPv6 ::1 is unavailable and full dual-stack coverage is required");
            std::cerr << "SKIP IPv6 CTM cases because ::1 is unavailable. "
                         "Set DC24H_REQUIRE_IPV6_LOOPBACK=1 to require IPv6 coverage.\n";
        }

        bool passed = true;
        for (const bool ipv6 : {false, true}) {
            if (ipv6 && !has_ipv6) {
                break;
            }
            for (const bool encrypted : {false, true}) {
                const auto scenario = std::string(ipv6 ? "IPv6 " : "IPv4 ") + (encrypted ? "ADCS" : "ADC");
                try {
                    routing_recovery_and_privacy(argv[1], argv[2], ipv6, encrypted);
                    std::cout << scenario << " passed\n";
                } catch (const std::exception& error) {
                    std::cerr << scenario << " failed. " << error.what() << '\n';
                    passed = false;
                }
            }
        }
        return passed ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
