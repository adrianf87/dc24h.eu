#include "adc_process_test_hub.hpp"

#include <openssl/err.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <sys/socket.h>

#include <cerrno>
#include <future>
#include <iostream>
#include <regex>
#include <thread>

namespace {
using namespace process_test;

using Counters = std::array<unsigned long, 4>;

Counters counters(const std::string& log) {
    static const std::regex pattern(
        R"(ADC stopped; frames=([0-9]+) unknown_commands=([0-9]+) invalid_frames=([0-9]+) keepalives=([0-9]+))");
    std::smatch match;
    require(std::regex_search(log, match, pattern), "Missing ADC shutdown counters");
    return {std::stoul(match[1]), std::stoul(match[2]), std::stoul(match[3]), std::stoul(match[4])};
}

void expect_log(const std::string& log, std::string_view expected,
                std::source_location where = std::source_location::current()) {
    require(log.find(expected) != log.npos, "Missing shutdown log entry: " + std::string(expected), where);
}

void expect_counters(const std::string& log, const Counters& expected,
                     std::source_location where = std::source_location::current()) {
    require(counters(log) == expected, "Unexpected ADC shutdown counters", where);
}

void expect_tls_version(const AdcPeer& peer) {
    require(peer.tls_version() == TLS1_2_VERSION || peer.tls_version() == TLS1_3_VERSION,
            "Unexpected negotiated TLS version");
}

class TransportTests {
public:
    TransportTests(std::string binary, std::string openssl)
        : binary_(std::move(binary)), openssl_(std::move(openssl)) {}

    void rebind_after_live_sessions() const {
        auto running = hub({.plain = false});
        const auto port = running.tls_port();
        auto first = running.connect(true);
        auto second = running.connect(true);
        first->login("UpgradeFirst", 48);
        second->login("UpgradeSecond", 49);
        expect_prefix(*first, "BINF " + second->sid + ' ');

        // Match the installer listener probe's SO_REUSEADDR behavior.
        const auto probe = [&](bool reuse, bool available) {
            const Fd socket(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
            require(socket.get() >= 0, "Cannot open ADCS bind probe");
            if (reuse) {
                const int enabled = 1;
                require(::setsockopt(socket.get(), SOL_SOCKET, SO_REUSEADDR, &enabled, sizeof(enabled)) == 0,
                        "Cannot enable SO_REUSEADDR for probe");
            }
            sockaddr_in address{};
            address.sin_family = AF_INET;
            address.sin_port = htons(static_cast<std::uint16_t>(port));
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            const int result = ::bind(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address));
            if (available) {
                require(result == 0 && ::listen(socket.get(), 1) == 0, "Stopped ADCS port cannot be reopened");
            } else {
                require(result == -1 && errno == EADDRINUSE, "Expected ADCS port to be in use");
            }
        };
        probe(true, false);
        running.stop();
        ERR_raise(ERR_LIB_USER, 1);
        first->expect_eof();
        second->expect_eof();
        first.reset();
        second.reset();
        probe(false, false);
        probe(true, true);

        auto upgraded = hub({.plain = false, .tls_port = port});
        auto reconnected = upgraded.connect(true);
        reconnected->login("UpgradeReconnected", 50);
        upgraded.stop();
    }

    void tls_and_adc_parser() const {
        auto running = hub();
        auto peer = running.connect(true);
        expect_tls_version(*peer);
        peer->write("HSUP ADBASE\nBMSG ABC2 Cześć\\s😀\n");
        peer->finish_tls();
        const auto log = running.stop();
        expect_counters(log, {2, 0, 0, 0});
        expect_log(log, "ADCS stopped; handshakes=1");
    }

    void certificate_identity() const {
        auto running = hub({.plain = false, .subject_alt_names = "DNS:localhost"});
        const auto context = trust_loopback_certificate(running.cert());
        {
            const auto socket = running.connect_socket(true);
            const TlsSession peer(SSL_new(context.get()), SSL_free);
            require(peer && SSL_set_fd(peer.get(), socket.get()) == 1 &&
                    X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(peer.get()), "127.0.0.1") == 1,
                    "Cannot configure IP SAN verification");
            require(SSL_connect(peer.get()) != 1 && SSL_get_verify_result(peer.get()) == X509_V_ERR_IP_ADDRESS_MISMATCH,
                    "DNS-only certificate passed literal IP verification");
            ERR_clear_error();
        }
        {
            auto peer = running.connect(true);
            expect_tls_version(*peer);
            peer->send("HSUP ADBASE");
        }
        running.stop();
    }

    void base_syntax_recovery() const {
        auto running = hub();
        auto peer = running.connect(true);
        peer->write_fragmented("ISID ABC0\nHMSG hi lowerPRIVATETLS\nHSUP ADBASE ADTIGR\nBINF ABC2 NIJoanna DE\n", 3);
        peer->finish_tls();
        const auto log = running.stop();
        expect_counters(log, {2, 0, 2, 0});
        expect_private_values_absent(log, {"PRIVATETLS"});
    }

    void mixed_listeners() const {
        auto running = hub();
        {
            AdcPeer invalid(running.connect_socket(true));
            invalid.write("NOT TLS\n");
            invalid.drain_until_closed();
        }
        {
            auto plain = running.connect();
            plain->send("HSUP ADBASE");
            require(::shutdown(plain->socket(), SHUT_WR) == 0, "Cannot half-close ADC connection");
            plain->drain_until_closed();
        }
        auto peer = running.connect(true);
        peer->send("HSUP ADTIGR");
        peer->finish_tls();
        const auto log = running.stop(SIGINT);
        require(counters(log).front() == 2, "Expected two ADC frames over mixed listeners");
        expect_log(log, "ADCS stopped; handshakes=1 incomplete=1");
    }

    void invalid_credentials() const {
        const TestDirectory directory("dc24h-adcs-keys");
        const auto cert = directory.path / "certificate.pem";
        const auto key = directory.path / "private.pem";
        const auto openssl_log = directory.path / "openssl.log";
        create_loopback_certificate(openssl_, cert, key, openssl_log);
        const auto server_log = directory.path / "startup.log";
        auto rejected = [&](std::vector<std::string> arguments, int expected) {
            arguments.insert(arguments.begin(), binary_);
            Child child(std::move(arguments), server_log);
            require(child.wait(5s, "hub with invalid TLS configuration") == expected, "Unexpected hub exit status");
            expect_private_values_absent(read_file(server_log), {" listening on ", "Enter PEM pass phrase"});
        };
        rejected({"--adcs-listen", "127.0.0.1:0"}, 2);
        rejected({"--tls-cert", cert.string()}, 2);
        rejected({"--tls-key", key.string()}, 2);
        rejected({"--listen", "127.0.0.1:0", "--adcs-listen", "127.0.0.1:0",
                  "--tls-cert", cert.string(), "--tls-key", cert.string()}, 1);

        const auto other_key = directory.path / "other.pem";
        create_loopback_certificate(openssl_, directory.path / "other-cert.pem", other_key, openssl_log);
        const auto encrypted = directory.path / "encrypted.pem";
        run_command({openssl_, "pkey", "-in", key.string(), "-aes-256-cbc", "-passout", "pass:temporary-test-only",
                     "-out", encrypted.string()}, openssl_log, "encrypted test key", 5s);
        for (const auto& invalid : {other_key, encrypted, directory.path / "missing.pem"}) {
            rejected({"--adcs-listen", "127.0.0.1:0", "--tls-cert", cert.string(), "--tls-key", invalid.string()}, 1);
        }
    }

    void explicit_tls_versions() const {
        for (const int version : {TLS1_2_VERSION, TLS1_3_VERSION}) {
            auto running = hub();
            const auto context = trust_loopback_certificate(running.cert());
            require(SSL_CTX_set_min_proto_version(context.get(), version) == 1 &&
                    SSL_CTX_set_max_proto_version(context.get(), version) == 1, "Cannot pin test TLS version");
            AdcPeer peer(running.connect_socket(true), &context);
            require(peer.tls_version() == version, "Incorrect negotiated TLS version");
            peer.send("HSUP ADBASE");
            peer.finish_tls();
            expect_counters(running.stop(), {1, 0, 0, 0});
        }
    }

    void tls_only_fragmentation() const {
        auto running = hub({.plain = false});
        auto peer = running.connect(true);
        peer->write_fragmented("HSUP ADBASE\n", 1);
        peer->finish_tls();
        const auto log = running.stop();
        expect_private_values_absent(log, {"Network listening on"});
        expect_counters(log, {1, 0, 0, 0});
    }

    void ipv6_login() const {
        if (!ipv6_loopback_available()) {
            require(!ipv6_loopback_required(), "IPv6 ::1 is unavailable and full dual-stack coverage is required");
            std::cerr << "SKIP IPv6 ADCS login because ::1 is unavailable\n";
            return;
        }
        auto running = hub({.ipv6 = true, .plain = false});
        const auto context = trust_loopback_certificate(running.cert());
        require(SSL_CTX_set_min_proto_version(context.get(), TLS1_3_VERSION) == 1, "Cannot require TLS 1.3");
        AdcPeer peer(running.connect_socket(true), &context);
        const auto login = peer.login("IPv6Client", 51, {.ipv6 = true});
        const auto self = "BINF " + peer.sid + ' ';
        bool loopback = false;
        for (const auto& frame : login) {
            if (frame.starts_with(self)) {
                loopback = frame.find(" I6::1") != frame.npos;
            }
        }
        require(loopback, "Missing observed IPv6 loopback address in roster");
        peer.finish_tls();
        expect_counters(running.stop(), {2, 0, 0, 0});
    }

    void stalled_handshake() const {
        auto running = hub({.network_settings = "idle_timeout=1\n"});
        {
            AdcPeer stalled(running.connect_socket(true));
            stalled.write("\x16"); // Incomplete ClientHello must not refresh the timeout.
            stalled.expect_eof();
        }
        auto recovered = running.connect(true);
        recovered->send("HSUP ADBASE");
        recovered->finish_tls();
        const auto log = running.stop();
        expect_log(log, "handshakes=1 incomplete=1");
        expect_counters(log, {1, 0, 0, 0});
    }

    void legacy_tls_rejection() const {
        auto running = hub();
        {
            const auto socket = running.connect_socket(true);
            const TlsContext context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
            require(context && SSL_CTX_set_min_proto_version(context.get(), TLS1_VERSION) == 1 &&
                    SSL_CTX_set_max_proto_version(context.get(), TLS1_1_VERSION) == 1 &&
                    SSL_CTX_set_cipher_list(context.get(), "ALL:@SECLEVEL=0") == 1, "Cannot configure legacy TLS client");
            const TlsSession peer(SSL_new(context.get()), SSL_free);
            require(peer && SSL_set_fd(peer.get(), socket.get()) == 1, "Cannot attach legacy TLS client");
            const int result = SSL_connect(peer.get());
            require(result != 1 && SSL_get_error(peer.get(), result) == SSL_ERROR_SSL, "Legacy handshake was not rejected");
            ERR_clear_error();
        }
        auto recovered = running.connect(true);
        recovered->send("HSUP ADBASE");
        recovered->finish_tls();
        expect_log(running.stop(), "handshakes=1 incomplete=1");
    }

    void reset_during_handshake() const {
        auto running = hub({.extra_sections = "[security]\nmax_tls_handshakes_per_ip=64\ntls_start_burst=64\n"});
        const auto context = trust_loopback_certificate(running.cert());
        const TlsSession hello(SSL_new(context.get()), SSL_free);
        require(hello != nullptr, "Cannot create ClientHello session");
        std::unique_ptr<BIO, decltype(&BIO_free)> input(BIO_new(BIO_s_mem()), BIO_free);
        std::unique_ptr<BIO, decltype(&BIO_free)> output(BIO_new(BIO_s_mem()), BIO_free);
        require(input && output, "Cannot create ClientHello memory streams");
        auto* wire = output.get();
        SSL_set_bio(hello.get(), input.release(), output.release());
        SSL_set_connect_state(hello.get());
        const int handshake = SSL_do_handshake(hello.get());
        require(SSL_get_error(hello.get(), handshake) == SSL_ERROR_WANT_READ, "Expected ClientHello bytes");
        std::array<char, 4096> bytes{};
        const int size = BIO_read(wire, bytes.data(), static_cast<int>(bytes.size()));
        require(size > 0 && BIO_ctrl_pending(wire) == 0, "Cannot capture full ClientHello");

        for (int count = 0; count < 32; ++count) {
            const auto socket = running.connect_socket(true);
            send_all(socket.get(), std::string_view(bytes.data(), static_cast<std::size_t>(size)));
            const linger reset{1, 0};
            require(::setsockopt(socket.get(), SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)) == 0,
                    "Cannot configure test connection reset");
        }
        auto recovered = running.connect(true);
        recovered->send("HSUP ADBASE");
        recovered->finish_tls();
        expect_counters(running.stop(), {1, 0, 0, 0});
    }

    void concurrent_bad_handshakes_after_restart() const {
        for (int generation = 0; generation < 2; ++generation) {
            auto running = hub();
            std::vector<std::future<void>> workers;
            for (int worker = 0; worker < 8; ++worker) {
                workers.push_back(std::async(std::launch::async, [&running, worker] {
                    for (int index = worker; index < 12; index += 8) {
                        const auto socket = running.connect_socket(true);
                        send_all(socket.get(), "NOT TLS\n");
                    }
                }));
            }
            for (auto& worker : workers) {
                worker.get();
            }
            auto recovered = running.connect(true);
            recovered->send("HSUP ADBASE");
            recovered->finish_tls();
            const auto log = running.stop();
            expect_counters(log, {1, 0, 0, 0});
            expect_private_values_absent(log, {"event=output_limit"});
        }
    }

    void start_budget() const {
        auto running = hub({.extra_sections = "[security]\ntls_starts_per_second=1\ntls_start_burst=1\n"});
        auto first = running.connect(true);
        first->handshake();
        {
            AdcPeer denied(running.connect_socket(true));
            denied.expect_eof();
        }
        auto plain = running.connect();
        plain->handshake();
        first->finish_tls();
        std::this_thread::sleep_for(1050ms);
        auto recovered = running.connect(true);
        recovered->handshake();
        recovered->finish_tls();
        expect_log(running.stop(), "ADCS handshake start rate reached");
    }

    void simultaneous_streams_and_shutdown() const {
        // Give instrumented builds the same stream deadline at both ends.
        constexpr auto stream_io_timeout = 20s;
        auto running = hub({.extra_sections = "[security]\nmax_frames_per_second=100000\nframe_burst=100000\n"
                                               "parser_work_burst=67108864\noutput_timeout=" +
                                               std::to_string(stream_io_timeout.count()) + '\n'});
        const auto context = trust_loopback_certificate(running.cert());
        std::vector<std::unique_ptr<AdcPeer>> clients;
        for (unsigned index = 0; index < 12; ++index) {
            auto client = std::make_unique<AdcPeer>(running.connect_socket(true, stream_io_timeout), &context);
            client->login("Throughput" + std::to_string(index), index + 1);
            clients.push_back(std::move(client));
        }

        const std::string payload(60000, '\n');
        std::promise<void> start;
        const auto ready = start.get_future().share();
        std::vector<std::future<void>> exchanges;
        for (const auto& client : clients) {
            exchanges.push_back(std::async(std::launch::async, [peer = client.get(), ready, &payload] {
                require(ready.wait_for(5s) == std::future_status::ready, "TLS stream start timed out");
                peer->write(payload);
                const auto own = "BINF " + peer->sid + " DEStreamComplete";
                peer->send(own);
                while (peer->line() != own) {
                    // Earlier joins and other clients' updates can precede this acknowledgement.
                }
            }));
        }
        start.set_value();
        for (auto& exchange : exchanges) {
            exchange.get();
        }

        AdcPeer stalled(running.connect_socket(true));
        auto active = running.connect(true);
        active->handshake();
        expect_counters(running.stop(), {37, 0, 0, 720000});
        for (const auto& client : clients) {
            client->drain_until_closed(false);
        }
        active->expect_eof();
        require(stalled.drain_until_closed().empty(), "Incomplete handshake received application data");
    }

private:
    AdcHub hub(AdcHubOptions options = {}) const {
        options.strict_tls_eof = true;
        return AdcHub(binary_, openssl_, "dc24h-adcs", std::move(options));
    }

    const std::string binary_;
    const std::string openssl_;
};
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 3, "Expected the hub and OpenSSL executables");
        ::signal(SIGPIPE, SIG_IGN);
        const TransportTests tests(argv[1], argv[2]);
        const std::pair<std::string_view, void (TransportTests::*)() const> cases[] = {
            {"Rebind after live TLS sessions", &TransportTests::rebind_after_live_sessions},
            {"TLS negotiation and ADC parsing", &TransportTests::tls_and_adc_parser},
            {"DNS and IP certificate identity", &TransportTests::certificate_identity},
            {"Recovery after invalid ADC syntax", &TransportTests::base_syntax_recovery},
            {"Plain and TLS listeners", &TransportTests::mixed_listeners},
            {"Invalid TLS credentials", &TransportTests::invalid_credentials},
            {"Explicit TLS 1.2 and TLS 1.3", &TransportTests::explicit_tls_versions},
            {"Fragmentation over a TLS-only listener", &TransportTests::tls_only_fragmentation},
            {"IPv6 login", &TransportTests::ipv6_login},
            {"Stalled TLS handshake", &TransportTests::stalled_handshake},
            {"Legacy TLS rejection", &TransportTests::legacy_tls_rejection},
            {"TCP resets during TLS handshakes", &TransportTests::reset_during_handshake},
            {"Concurrent invalid TLS handshakes", &TransportTests::concurrent_bad_handshakes_after_restart},
            {"TLS handshake start quota", &TransportTests::start_budget},
            {"Concurrent TLS streams and shutdown", &TransportTests::simultaneous_streams_and_shutdown}
        };
        bool passed = true;
        for (const auto& [name, run] : cases) {
            try {
                (tests.*run)();
                std::cout << name << " passed\n";
            } catch (const std::exception& error) {
                std::cerr << name << " failed. " << error.what() << '\n';
                passed = false;
            }
        }
        return passed ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
