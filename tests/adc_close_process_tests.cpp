#include "process_test_support.hpp"

#include "dc24h/adc/identity_hash.hpp"
#include "dc24h/version.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>

#include <array>
#include <cerrno>
#include <fstream>
#include <iostream>
#include <regex>
#include <sstream>
#include <thread>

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
    Hub(const std::string& runner, const Credentials& credentials, bool idle_off = false) {
        std::vector<std::string> arguments{runner, credentials.cert.string(), credentials.key.string()};
        if (idle_off) {
            arguments.emplace_back("--idle-off");
        }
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

void send_tcp(int socket, std::string_view bytes) {
    while (!bytes.empty()) {
        const auto size = ::send(socket, bytes.data(), bytes.size(), MSG_NOSIGNAL);
        if (size < 0 && errno == EINTR) {
            continue;
        }
        require(size > 0, "Fixture TCP write failed");
        bytes.remove_prefix(static_cast<std::size_t>(size));
    }
}

class Peer {
public:
    explicit Peer(Fd socket, const TlsContext* context = nullptr) : socket_(std::move(socket)) {
        if (context != nullptr) {
            tls_ = connect_loopback_tls(*context, socket_.get());
        }
    }

    std::string sid;

    void send(const std::string& frame) { write(frame + '\n'); }

    void write(std::string_view bytes) {
        if (!tls_) {
            send_tcp(socket_.get(), bytes);
            return;
        }
        std::size_t written = 0;
        require(SSL_write_ex(tls_.get(), bytes.data(), bytes.size(), &written) == 1 && written == bytes.size(),
                "Fixture TLS write failed");
    }

    std::string line() {
        std::array<char, 4096> buffer{};
        for (;;) {
            const auto end = pending_.find('\n');
            if (end != pending_.npos) {
                auto frame = pending_.substr(0, end);
                pending_.erase(0, end + 1);
                return frame;
            }
            ssize_t size;
            if (tls_) {
                size = SSL_read(tls_.get(), buffer.data(), static_cast<int>(buffer.size()));
            } else {
                do {
                    size = ::recv(socket_.get(), buffer.data(), buffer.size(), 0);
                } while (size < 0 && errno == EINTR);
            }
            require(size > 0, "Hub closed or timed out before sending a complete ADC reply");
            pending_.append(buffer.data(), static_cast<std::size_t>(size));
            require(pending_.size() <= 256 * 1024, "ADC reply exceeded its bound");
        }
    }

    void login(const std::string& nick, unsigned seed) {
        send("HSUP ADBASE ADTIGR");
        require(line() == "ISUP ADBASE ADTIGR", "Invalid support reply");
        const auto sid_frame = line();
        static const std::regex sid_format(R"(ISID [A-Z2-7]{4})");
        require(std::regex_match(sid_frame, sid_format), "Invalid fixture SID");
        sid = sid_frame.substr(5);

        dc24h::adc::TigerDigest pid{};
        for (std::size_t i = 0; i < pid.size(); ++i) {
            pid[i] = static_cast<std::uint8_t>(seed + i);
        }
        const auto cid = dc24h::adc::tiger192(pid);
        require(cid.has_value(), "Cannot hash the fixture PID");
        send("BINF " + sid + " NI" + nick + " ID" + dc24h::adc::tiger_base32(*cid) + " PD" +
             dc24h::adc::tiger_base32(pid) + R"( I40.0.0.0 DEHello\sworld XXPrivateUnknown)");
        read_roster();

        require(line() == R"(IMSG Welcome\s)" + nick + R"(\sto\sdc24h.eu)", "Invalid personalized welcome");
        require(line() == R"(IMSG Software:\sdc24h.eu\s)" + std::string(dc24h::version), "Invalid software version");
        static const std::regex uptime(R"(IMSG Uptime:\\s[0-9]+\\s(?:year|week|day|hour|minute|second)s?)");
        static const std::regex users(R"(IMSG Users:\\s[1-9][0-9]*)");
        static const std::regex share(R"(IMSG Share:\\s[0-9]+(?:\.[0-9]{2})?\\s(?:[KMGTPEZY]i)?B)");
        require(std::regex_search(line(), uptime, std::regex_constants::match_continuous), "Invalid uptime summary");
        require(std::regex_match(line(), users), "Invalid user count summary");
        require(std::regex_match(line(), share), "Invalid share summary");
    }

private:
    void read_roster() {
        auto frame = line();
        require(frame.starts_with("IINF "), "Missing hub information");
        const auto own_prefix = "BINF " + sid + " ";
        std::string previous;
        for (unsigned frames = 1; frames < 100; ++frames) {
            require(frame.find(" PD") == frame.npos && frame.find(" XX") == frame.npos, "Roster exposed a private field");
            if (frame.starts_with(own_prefix)) {
                std::istringstream bot(previous);
                std::string command, bot_sid, field;
                require((bot >> command >> bot_sid) && command == "BINF" && bot_sid != sid, "Invalid bot INF");
                while (bot >> field) {
                    if (field == "CT23") {
                        return;
                    }
                }
                throw std::runtime_error("Roster bot lacks its client type");
            }
            previous = std::move(frame);
            frame = line();
        }
        throw std::runtime_error("Roster did not reach the peer's own INF");
    }

    Fd socket_;
    TlsSession tls_{nullptr, SSL_free};
    std::string pending_;
};

long rss_kib(pid_t pid) {
    std::ifstream status("/proc/" + std::to_string(pid) + "/status");
    require(status.is_open(), "Cannot read fixture /proc status");
    for (std::string row; std::getline(status, row);) {
        if (row.starts_with("VmRSS:")) {
            std::istringstream value(row.substr(6));
            long kib = 0;
            std::string unit;
            require((value >> kib >> unit) && unit == "kB", "Invalid fixture VmRSS");
            return kib;
        }
    }
    throw std::runtime_error("Fixture /proc status has no VmRSS");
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
            send_tcp(socket.get(), "\x16\x03");
        }
        clients.push_back(std::move(socket));
    }

    Peer healthy(connect_tcp(hub.port()));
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
        Peer plain(connect_tcp(hub.port()));
        plain.login("ReconnectPlain", 210);
        Peer encrypted(connect_tcp(hub.port(true)), &tls);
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
    Hub hub(runner, credentials, idle_off);
    Peer producer(connect_tcp(hub.port()));
    producer.login("Producer", 1);

    Peer slow_tcp(connect_tcp(hub.port(), 5s, true));
    slow_tcp.login("SlowTCP", 2);
    require(producer.line().starts_with("BINF " + slow_tcp.sid + " "), "Producer missed the slow TCP peer");
    Peer slow_tls(connect_tcp(hub.port(true), 5s, true), &tls);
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

    Peer fresh(connect_tcp(hub.port()));
    fresh.login("Fresh", 4);
    require(hub.log().find("event=login_rejected") == std::string::npos, "A login was unexpectedly rejected");
    hub.stop();
    const auto log = hub.log();
    require(occurrences(log, "event=close_timeout") == drain_count, "Unexpected number of terminal close deadlines");
    require(log.find(std::string(30, 'x')) == log.npos, "Fixture hub logged private ADC payload");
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
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
