#include "adc_process_test_peer.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>

#include <iostream>
#include <regex>
#include <thread>
#include <utility>

namespace {
using namespace process_test;

struct Credentials {
    explicit Credentials(const std::string& openssl) {
        create_loopback_certificate(openssl, cert, key, directory.path / "openssl.log");
    }

    const TestDirectory directory{"dc24h-close-tls"};
    const fs::path cert = directory.path / "certificate.pem";
    const fs::path key = directory.path / "private.pem";
};

std::size_t occurrences(std::string_view log, std::string_view token) {
    std::size_t total = 0;
    for (auto offset = log.find(token); offset != log.npos; offset = log.find(token, offset + token.size())) {
        ++total;
    }
    return total;
}

std::optional<unsigned> bound_port(const std::string& log, const std::regex& format) {
    std::smatch match;
    if (!std::regex_search(log, match, format)) {
        return std::nullopt;
    }
    const auto port = std::stoul(match[1].str());
    require(port > 0 && port <= 65535, "Invalid loopback listener port");
    return static_cast<unsigned>(port);
}

class Hub {
public:
    Hub(const std::string& runner, const Credentials& credentials, std::string_view mode = {}) {
        std::vector<std::string> arguments{runner, credentials.cert.string(), credentials.key.string()};
        if (!mode.empty()) { arguments.emplace_back(mode); }
        const Fd input(::open("/dev/null", O_RDONLY | O_CLOEXEC));
        const Fd output(::open(output_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        const Fd log(::open(log_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        process_ = std::make_unique<Child>(std::move(arguments), input.get(), output.get(), log.get());

        static const std::regex adc(R"(Network listening on 127\.0\.0\.1:([0-9]+)\n)");
        static const std::regex adcs(R"(ADCS listening on 127\.0\.0\.1:([0-9]+)\n)");
        wait_for([&](const std::string& text) {
            const auto plain = bound_port(text, adc);
            const auto secure = bound_port(text, adcs);
            if (!plain || !secure) {
                return false;
            }
            plain_port_ = *plain;
            tls_port_ = *secure;
            return true;
        }, std::chrono::steady_clock::now() + 5s, "ADC and ADCS listeners did not start");
    }

    unsigned port(bool secure = false) const { return secure ? tls_port_ : plain_port_; }
    pid_t pid() const { return process_->pid(); }
    std::string log() const { return read_file(log_); }

    void wait_for(const auto& condition, std::chrono::steady_clock::time_point deadline,
                  std::string_view failure) {
        for (;;) {
            require(!process_->poll(), "Fixture hub exited before the expected event");
            require(std::chrono::steady_clock::now() < deadline, failure);
            if (condition(log())) {
                return;
            }
            std::this_thread::sleep_for(10ms);
        }
    }

    void stop() {
        const auto started = std::chrono::steady_clock::now();
        process_->signal(SIGTERM, "close deadline fixture hub");
        require(process_->wait(2s, "Fixture SIGTERM shutdown") == 0, "Fixture hub shutdown failed");
        require(std::chrono::steady_clock::now() - started < 2s, "Fixture SIGTERM exceeded two seconds");
        require(read_file(output_).empty(), "Fixture hub wrote to stdout");
        const auto text = log();
        require(occurrences(text, "Core stopped") == 1, "Expected one core shutdown");
        require(occurrences(text, "Network stopped; all TCP sockets closed") == 1, "Expected one network shutdown");
    }

private:
    const TestDirectory directory_{"dc24h-close-hub"};
    const fs::path output_ = directory_.path / "hub.out";
    const fs::path log_ = directory_.path / "hub.log";
    std::unique_ptr<Child> process_;
    unsigned plain_port_ = 0;
    unsigned tls_port_ = 0;
};

Fd connect_tcp(unsigned port, std::chrono::seconds timeout = 3s, bool small_receive_buffer = false) {
    Fd fd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    require(fd.get() >= 0, "Cannot open loopback fixture socket");
    const timeval limit{timeout.count(), 0};
    require(::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)) == 0 &&
            ::setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit)) == 0, "Cannot set socket timeouts");
    if (small_receive_buffer) {
        const int size = 1024;
        require(::setsockopt(fd.get(), SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) == 0,
                "Cannot restrict the fixture receive buffer");
    }
    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    endpoint.sin_port = htons(static_cast<uint16_t>(port));
    endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    require(::connect(fd.get(), reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) == 0,
            "Cannot connect to fixture loopback listener");
    return fd;
}

void half_open_tls(const std::string& runner, const std::string& openssl) {
    const Credentials credentials(openssl);
    Hub hub(runner, credentials);
    const auto before = rss_kib(hub.pid());
    std::vector<Fd> clients;
    for (unsigned index = 0; index < 20; ++index) {
        auto socket = connect_tcp(hub.port(true), 1s);
        if (index % 2 == 0) {
            // Incomplete TLS record header, held open through SIGTERM.
            send_all(socket.get(), "\x16\x03");
        }
        clients.push_back(std::move(socket));
    }

    AdcPeer healthy(connect_tcp(hub.port()));
    healthy.login("PressureHealthy", 220);
    const auto message = "BMSG " + healthy.sid + " StillAlive";
    healthy.send(message);
    require(healthy.line() == message, "Healthy ADC peer stalled among incomplete TLS handshakes");
    require(rss_kib(hub.pid()) - before <= 64 * 1024, "Stalled handshakes exceeded the 64 MiB RSS growth budget");
    hub.stop();
    require(hub.log().find("PressureHealthy") == std::string::npos, "Fixture hub logged a nickname");
}

void reconnect_three_lifetimes(const std::string& runner, const std::string& openssl) {
    const Credentials credentials(openssl);
    const auto tls = trust_loopback_certificate(credentials.cert);
    for (unsigned lifetime = 0; lifetime < 3; ++lifetime) {
        Hub hub(runner, credentials);
        AdcPeer plain(connect_tcp(hub.port()));
        plain.login("ReconnectPlain", 210);
        AdcPeer encrypted(connect_tcp(hub.port(true)), &tls);
        encrypted.login("ReconnectTls", 211);
        require(plain.line().starts_with("BINF " + encrypted.sid + " "), "ADC observer missed the TLS peer's arrival");
        const auto half_open = connect_tcp(hub.port(true));
        for (unsigned ordinal = 0; ordinal < 3; ++ordinal) {
            const auto command = "BSTA " + plain.sid + " 000 ShutdownQueued" + std::to_string(ordinal);
            plain.send(command);
            require(plain.line() == command, "ADC producer did not receive the queued status");
            // Leave the corresponding TLS output unread until the hub stops.
        }
        hub.stop();
    }
}

void blocked_output(const std::string& runner, const std::string& openssl, bool idle_off) {
    const Credentials credentials(openssl);
    const auto tls = trust_loopback_certificate(credentials.cert);
    Hub hub(runner, credentials, idle_off ? "--idle-off" : "");
    AdcPeer producer(connect_tcp(hub.port()));
    producer.login("Producer", 1);

    AdcPeer slow_tcp(connect_tcp(hub.port(), 5s, true));
    slow_tcp.login("SlowTCP", 2);
    require(producer.line().starts_with("BINF " + slow_tcp.sid + " "), "Producer missed the slow TCP peer");
    AdcPeer slow_tls(connect_tcp(hub.port(true), 5s, true), &tls);
    slow_tls.login("SlowTLS", 3);
    require(producer.line().starts_with("BINF " + slow_tls.sid + " "), "Producer missed the slow TLS peer");
    if (idle_off) {
        // The TLS peer drains a partial frame while the TCP peer hits its output deadline.
        slow_tls.write("BMSG ");
    }
    const std::string payload(2048, 'x');
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    for (unsigned burst = 0; burst < 40; ++burst) {
        for (const auto* target : {&slow_tcp, &slow_tls}) {
            producer.send("DSTA " + producer.sid + " " + target->sid + " 199 " + payload);
        }
        std::this_thread::sleep_for(20ms);
    }
    const std::size_t drain_count = idle_off ? 1 : 2;
    hub.wait_for([&](const std::string& log) {
        return occurrences(log, "event=close_timeout") == drain_count &&
               (!idle_off || occurrences(log, "event=output_timeout") == 1);
    }, deadline, "Expected close/output deadlines did not fire within five seconds");
    require(hub.log().find("event=output_limit") == std::string::npos, "Output quota masked the deadline under test");

    AdcPeer fresh(connect_tcp(hub.port()));
    fresh.login("Fresh", 4);
    require(hub.log().find("event=login_rejected") == std::string::npos, "A login was unexpectedly rejected");
    hub.stop();
    const auto log = hub.log();
    require(occurrences(log, "event=close_timeout") == drain_count, "Unexpected number of terminal close deadlines");
    require(log.find(std::string(30, 'x')) == log.npos, "Fixture hub logged private ADC payload");
}
void partial_write_failure(const std::string& runner, const std::string& openssl) {
    const Credentials credentials(openssl);
    Hub hub(runner, credentials, "--partial-write-failure");
    AdcPeer failed(connect_tcp(hub.port()));
    failed.handshake();
    failed.send(failed.identity("WriteFailure", adc_identity(5)));
    require(failed.line().starts_with("IINF "), "Missing hub INF before the failed roster");
    require(failed.line().starts_with("BINF 7777 "), "Missing bot INF before the failed own INF");
    require(failed.drain_until_closed() == "BINF ", "Hub continued the stream after a failed partial write");

    AdcPeer fresh(connect_tcp(hub.port()));
    fresh.login("AfterWriteFailure", 5); // Same CID must be available after cleanup.
    hub.stop();
    const auto log = hub.log();
    require(occurrences(log, "event=write_error") == 1 && log.find("successful_logins=1") != log.npos,
            "Partial write produced readiness or lacked transport cleanup");
}

void unwritten_tcp_output(const std::string& runner, const std::string& openssl) {
    const Credentials credentials(openssl);
    Hub hub(runner, credentials, "--block-private-message");
    AdcPeer source(connect_tcp(hub.port()));
    source.login("CloseSource", 14);
    AdcPeer target(connect_tcp(hub.port()));
    target.login("CloseTarget", 15);
    require(source.line().starts_with("BINF " + target.sid + " "), "Source missed the target's arrival");

    source.send("DMSG " + source.sid + ' ' + target.sid + " Unwritten PM" + source.sid);
    const auto terminal = target.drain_until_closed();
    require(hub.log().find("Fixture blocked a private TCP message") != std::string::npos, "The fixture never reached send");
    require(terminal.starts_with("ISTA 230 ") && terminal.find("\nIQUI " + target.sid + " ") != std::string::npos,
            "An unwritten TCP message blocked the terminal status or quit");
    hub.stop();
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 3, "Expected the close fixture runner and OpenSSL executable");
        ::signal(SIGPIPE, SIG_IGN);
        const std::string runner = argv[1];
        const std::string openssl = argv[2];
        std::cout << "Blocked TCP and TLS output with idle timeout\n";
        blocked_output(runner, openssl, false);
        std::cout << "Blocked TCP and TLS output with idle timeout disabled\n";
        blocked_output(runner, openssl, true);
        std::cout << "Half-open TLS and healthy ADC progress\n";
        half_open_tls(runner, openssl);
        std::cout << "Bounded shutdown across three lifetimes\n";
        reconnect_three_lifetimes(runner, openssl);
        std::cout << "Failed write after a partial own BINF\n";
        partial_write_failure(runner, openssl);
        std::cout << "Terminal notice after a zero-byte TCP write\n";
        unwritten_tcp_output(runner, openssl);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
