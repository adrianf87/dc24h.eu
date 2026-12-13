#include "adc_process_test_peer.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <signal.h>

#include <iostream>
#include <thread>

namespace {
using namespace process_test;
using Clock = std::chrono::steady_clock;

class Hub {
public:
    Hub(const std::string& binary, const std::string& openssl) {
        const auto ini = directory_.path / "hub.ini";
        const auto cert = directory_.path / "certificate.pem";
        create_loopback_certificate(openssl, cert, directory_.path / "private.pem", directory_.path / "openssl.log");
        tls_ = trust_loopback_certificate(cert);
        SSL_CTX_set_options(tls_.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);

        write_private_file(ini, "[network]\nlisten=127.0.0.1:0\nadcs_listen=127.0.0.1:0\n"
                                "[tls]\ncertificate=certificate.pem\nprivate_key=private.pem\n");
        const Fd input(::open("/dev/null", O_RDONLY | O_CLOEXEC));
        const Fd output(::open(output_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        const Fd log(::open(log_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        child_ = std::make_unique<Child>(
            std::vector<std::string>{binary, "--config", ini.string(), "--log-connections", "on"},
            input.get(), output.get(), log.get());

        static const std::regex adc(R"(Network listening on 127\.0\.0\.1:([0-9]+)\n)");
        static const std::regex adcs(R"(ADCS listening on 127\.0\.0\.1:([0-9]+)\n)");
        const auto deadline = Clock::now() + 5s;
        do {
            const auto logs = read_file(log_);
            require(!child_->poll(), "MSG fixture hub exited during startup\n" + logs);
            std::smatch plain, secure;
            if (std::regex_search(logs, plain, adc) && std::regex_search(logs, secure, adcs)) {
                adc_port_ = parse_port(plain);
                adcs_port_ = parse_port(secure);
                return;
            }
            std::this_thread::sleep_for(10ms);
        } while (Clock::now() < deadline);
        throw std::runtime_error("MSG fixture listeners did not start\n" + read_file(log_));
    }

    AdcPeer peer(bool encrypted) const {
        return AdcPeer(connect_socket(encrypted ? adcs_port_ : adc_port_), encrypted ? &tls_ : nullptr);
    }

    std::string stop() {
        const auto started = Clock::now();
        child_->signal(SIGTERM, "MSG fixture hub");
        const auto status = child_->wait(2s, "MSG fixture hub shutdown");
        const auto logs = read_file(log_);
        require(status == 0, "MSG fixture hub shutdown failed\n" + logs);
        require(Clock::now() - started < 2s, "MSG fixture hub shutdown exceeded two seconds");
        require(read_file(output_).empty(), "MSG fixture hub wrote to stdout");
        constexpr std::string_view stopped = "Core stopped";
        const auto position = logs.find(stopped);
        require(position != logs.npos && logs.find(stopped, position + stopped.size()) == logs.npos,
                "Expected one core shutdown");
        require(logs.find("Network stopped; all TCP sockets closed") != logs.npos, "Missing network shutdown");
        return logs;
    }

private:
    static std::uint16_t parse_port(const std::smatch& match) {
        const auto port = std::stoul(match[1].str());
        require(port > 0 && port <= 65535, "Invalid loopback listener port");
        return static_cast<std::uint16_t>(port);
    }

    static Fd connect_socket(std::uint16_t port) {
        Fd socket(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        require(socket.get() >= 0, "Cannot open loopback fixture socket");
        const timeval timeout{3, 0};
        require(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
                ::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
                "Cannot set fixture socket timeouts");
        const int no_delay = 1;
        require(::setsockopt(socket.get(), IPPROTO_TCP, TCP_NODELAY, &no_delay, sizeof(no_delay)) == 0,
                "Cannot disable Nagle's algorithm for fragmented writes");
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_port = htons(port);
        endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        require(::connect(socket.get(), reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) == 0,
                "Cannot connect to fixture socket");
        return socket;
    }

    const TestDirectory directory_{"dc24h-msg"};
    const fs::path output_ = directory_.path / "hub.out";
    const fs::path log_ = directory_.path / "hub.log";
    TlsContext tls_{nullptr, SSL_CTX_free};
    std::unique_ptr<Child> child_;
    std::uint16_t adc_port_ = 0;
    std::uint16_t adcs_port_ = 0;
};

void expect_line(AdcPeer& peer, std::string_view expected,
                 std::source_location where = std::source_location::current()) {
    const auto actual = peer.line();
    require(actual == expected, "Expected ADC reply [" + std::string(expected) + "], received [" + actual + "]", where);
}

void expect_prefix(AdcPeer& peer, std::string_view expected,
                   std::source_location where = std::source_location::current()) {
    const auto actual = peer.line();
    require(actual.starts_with(expected),
            "Expected ADC prefix [" + std::string(expected) + "], received [" + actual + "]", where);
}

void valid_frames_and_syntax_recovery(const std::string& binary, const std::string& openssl) {
    Hub hub(binary, openssl);
    for (const bool encrypted : {false, true}) {
        auto peer = hub.peer(encrypted);
        peer.login(encrypted ? "CodecUser1" : "CodecUser0", encrypted ? 2 : 1);
        constexpr auto text = R"( PrivateŻółw\s😀\nline\\path)";
        const auto broadcast = "BMSG " + peer.sid;
        const auto echo = broadcast + text;
        // Split the UTF-8 bytes and ADC escapes across individual writes.
        peer.write_fragmented(echo + '\n', 1);
        expect_line(peer, echo);

        struct Frame {
            std::string prefix;
            std::string flags;
            std::string_view status;
        };
        const std::array frames{
            Frame{"HMSG", " ME0", "ISTA 125 "},
            Frame{"DMSG " + peer.sid + " ZZZZ", " PM" + peer.sid, "ISTA 140 "},
            Frame{"EMSG " + peer.sid + " ZZZZ", " PMDDDD ME1", "ISTA 125 "},
            Frame{"FMSG " + peer.sid + " +BASE-TCP4", " XXfuture XXagain", "ISTA 125 "},
        };
        for (const auto& frame : frames) {
            peer.write_fragmented(frame.prefix + text + frame.flags + '\n', 1);
            const auto reply = peer.line();
            require(reply.starts_with(frame.status) && reply.find(" FC" + frame.prefix.substr(0, 4)) != reply.npos,
                    "Unexpected status for " + frame.prefix + ": " + reply);
        }

        const auto recovered = broadcast + " ValidAfterSyntax";
        for (const auto& malformed : {broadcast, broadcast + " Bad\\q", broadcast + " hi bad", std::string(16385, 'x')}) {
            peer.send(malformed);
            peer.send(recovered);
            expect_line(peer, recovered);
        }
    }
    const auto logs = hub.stop();
    require(logs.find("Private") == logs.npos && logs.find("ValidAfterSyntax") == logs.npos,
            "Hub logs exposed message text");
}

void invalid_flags_source_and_readiness(const std::string& binary, const std::string& openssl) {
    Hub hub(binary, openssl);
    auto watcher = hub.peer(false);
    watcher.login("Watcher", 99);
    const auto login_bad = [&](bool encrypted) {
        auto peer = hub.peer(encrypted);
        peer.login("Bad", 1);
        expect_prefix(watcher, "BINF " + peer.sid + ' ');
        return peer;
    };
    for (const bool encrypted : {false, true}) {
        for (const auto* flags : {" PM", " PMabc0", " ME", " ME2", " ME0 ME1", " PMBBBB PMCCCC"}) {
            auto peer = login_bad(encrypted);
            peer.send("BMSG " + peer.sid + " PrivateBad" + flags);
            expect_prefix(peer, "ISTA 240 ");
            expect_prefix(peer, "IQUI " + peer.sid + ' ');
            require(peer.drain_until_closed().empty(), "Unexpected data after invalid MSG flags");
            expect_line(watcher, "IQUI " + peer.sid);
        }
        auto spoof = login_bad(encrypted);
        spoof.send("BMSG " + watcher.sid + " SpoofPrivate ME1");
        expect_prefix(spoof, "ISTA 240 ");
        expect_prefix(spoof, "IQUI " + spoof.sid + ' ');
        require(spoof.drain_until_closed().empty(), "Unexpected data after spoofed MSG sender");
        expect_line(watcher, "IQUI " + spoof.sid);

        auto early = hub.peer(encrypted);
        early.handshake();
        early.send("BMSG " + early.sid + " PrematurePrivate");
        expect_prefix(early, "ISTA 244 ");
        expect_prefix(early, "IQUI " + early.sid + ' ');
        require(early.drain_until_closed().empty(), "Unexpected data after premature MSG");
    }
    // The INF acknowledgement fences the observer stream after the rejected messages.
    const auto fence = "BINF " + watcher.sid + " DEAlive";
    watcher.send(fence);
    expect_line(watcher, fence);
    const auto logs = hub.stop();
    require(logs.find("Private") == logs.npos, "Hub logs exposed rejected message text");
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 3, "Expected the hub and OpenSSL executables");
        ::signal(SIGPIPE, SIG_IGN);
        valid_frames_and_syntax_recovery(argv[1], argv[2]);
        invalid_flags_source_and_readiness(argv[1], argv[2]);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
