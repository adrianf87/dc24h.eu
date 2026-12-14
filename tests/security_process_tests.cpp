#include "adc_process_test_hub.hpp"
#include "process_test_command.hpp"

#include <iostream>
#include <sys/socket.h>

namespace {
using namespace process_test;

class SecurityHub {
public:
    SecurityHub(const char* binary, const Arguments& args)
        : child_(append({binary}, args), streams_.in.get(), streams_.out.get(), streams_.err.get()),
          port_(wait_hub_listener(child_, streams_.error_path(), "Network listening on 127.0.0.1:")) {}

    AdcPeer connect(const char* source = nullptr) const {
        return AdcPeer(connect_ipv4_loopback(port_, 4s, source));
    }

    std::string stop() {
        const auto start = std::chrono::steady_clock::now();
        child_.signal(SIGTERM, "security fixture hub");
        const auto result = streams_.wait(child_, 3s);
        result.expect(0);
        require(std::chrono::steady_clock::now() - start < 2s, "Security fixture took too long to stop");
        require(result.out.empty(), "Security fixture wrote to stdout");
        require(count_text(result.err, "Core stopped") == 1, "Expected one core shutdown");
        contains(result.err, "Network stopped; all TCP sockets closed");
        return result.err;
    }

private:
    CommandStreams streams_;
    Child child_;
    unsigned port_;
};

void finish(AdcPeer& peer) {
    require(::shutdown(peer.socket(), SHUT_WR) == 0, "Cannot half-close fixture TCP socket");
    peer.drain_until_closed();
}

void expect_counters(std::string_view log, unsigned frames, unsigned invalid, unsigned keepalives = 0) {
    contains(log, "ADC stopped; frames=" + std::to_string(frames) +
                  " unknown_commands=0 invalid_frames=" + std::to_string(invalid) +
                  " keepalives=" + std::to_string(keepalives) + '\n');
}

void admission_limits(const char* binary, const char* openssl) {
    {
        SecurityHub hub(binary, {"--listen", "127.0.0.1:0", "--max-per-ip", "1"});
        auto first = hub.connect();
        hub.connect().drain_until_closed();
        finish(first);
        auto again = hub.connect();
        again.send("HSUP ADBASE");
        finish(again);
        const auto log = hub.stop();
        contains(log, "Security stopped; rejected=1 closed=0");
        expect_counters(log, 1, 0);
    }
    {
        SecurityHub hub(binary, {"--listen", "127.0.0.1:0", "--accepts-per-minute", "2"});
        for (int attempt = 0; attempt < 2; ++attempt) {
            auto peer = hub.connect();
            finish(peer);
        }
        hub.connect().drain_until_closed();
        auto independent = hub.connect("127.0.0.2");
        finish(independent);
        const auto log = hub.stop();
        contains(log, "accepted=3 rejected=1");
        contains(log, "Security stopped; rejected=1 closed=0");
        excludes(log, "127.0.0.2");
    }
    {
        SecurityHub hub(binary, {"--listen", "127.0.0.1:0", "--max-per-ip", "1"});
        auto first = hub.connect();
        require(!first.input_ready(100ms), "Idle TCP connection delivered data");
        auto independent = hub.connect("127.0.0.2");
        independent.send("HSUP ADBASE");
        finish(independent);
        hub.connect().drain_until_closed();
        finish(first);
        const auto log = hub.stop();
        contains(log, "accepted=2 rejected=1");
        excludes(log, "127.0.0.2");
    }
    {
        AdcHub hub(binary, openssl, "dc24h-security-tls", {
            .extra_sections = "[security]\nmax_connections_per_ip=1\n",
        });
        auto first = hub.connect();
        require(!first->input_ready(100ms), "Idle TCP connection delivered data");
        AdcPeer excess(hub.connect_socket(true, 4s));
        excess.drain_until_closed();
        finish(*first);
        auto secure = hub.connect(true);
        secure->send("HSUP ADBASE");
        secure->finish_tls();
        const auto log = hub.stop();
        contains(log, "Security stopped; rejected=1 closed=0");
        contains(log, "handshakes=1 incomplete=0");
    }
}

constexpr auto four_frames = "HSUP ADBASE\nHSUP ADBASE\nHSUP ADBASE\nHSUP ADBASE\n";

void frame_limits(const char* binary) {
    {
        SecurityHub hub(binary, {"--listen", "127.0.0.1:0", "--frames-per-second", "2", "--max-invalid-frames", "2"});
        auto flood = hub.connect();
        flood.write(four_frames);
        flood.drain_until_closed();
        auto invalid = hub.connect();
        invalid.write("HMSG invalid\\q\nHMSG invalid\\q\nHSUP IGNORED\n");
        invalid.drain_until_closed();
        auto healthy = hub.connect();
        healthy.send("HSUP ADBASE");
        finish(healthy);
        const auto log = hub.stop();
        contains(log, "Security stopped; rejected=0 closed=2");
        expect_counters(log, 3, 2);
    }
    {
        SecurityHub hub(binary, {"--listen", "127.0.0.1:0", "--frames-per-second", "2"});
        auto flood = hub.connect();
        flood.write("\n\n\nHSUP IGNORED\n");
        flood.drain_until_closed();
        const auto log = hub.stop();
        expect_counters(log, 0, 0, 2);
        contains(log, "Security stopped; rejected=0 closed=1");
    }
    {
        SecurityHub hub(binary, {"--listen", "127.0.0.1:0", "--max-invalid-frames", "1"});
        auto valid = hub.connect();
        valid.send("HMSG " + std::string(16384 - 5, 'x'));
        finish(valid);
        std::string parameters = "HMSG";
        for (int index = 0; index < 129; ++index) {
            parameters += " x";
        }
        for (const auto& frame : {"HMSG " + std::string(16385 - 5, 'x'), parameters, std::string("HMSG \xff")}) {
            auto peer = hub.connect();
            peer.send(frame);
            peer.drain_until_closed();
        }
        const auto log = hub.stop();
        expect_counters(log, 1, 3);
        contains(log, "Security stopped; rejected=0 closed=3");
    }
}

void transport_deadlines(const char* binary, const char* openssl) {
    {
        SecurityHub hub(binary, {"--listen", "127.0.0.1:0", "--partial-frame-timeout", "1",
                                 "--idle-timeout", "10", "--log-connections", "on"});
        auto slow = hub.connect();
        const auto start = std::chrono::steady_clock::now();
        slow.write("HSUP ADB");
        std::this_thread::sleep_for(450ms);
        slow.write("A");
        slow.drain_until_closed();
        require(std::chrono::steady_clock::now() - start < 2500ms, "Partial frame deadline slipped");
        auto healthy = hub.connect();
        healthy.send("HSUP ADBASE");
        finish(healthy);
        const auto log = hub.stop();
        contains(log, "event=partial_frame_timeout");
        contains(log, "Security stopped; rejected=0 closed=1");
        expect_counters(log, 1, 1);
    }
    {
        SecurityHub hub(binary, {"--listen", "127.0.0.1:0", "--partial-frame-timeout", "1", "--idle-timeout", "10"});
        auto peer = hub.connect();
        peer.write("HSUP AD");
        std::this_thread::sleep_for(650ms);
        peer.write("BASE ADTIGR\nHSUP NEW");
        expect_line(peer, "ISUP ADBASE ADTIGR");
        expect_prefix(peer, "ISID ");
        std::this_thread::sleep_for(500ms);
        require(!peer.input_ready(100ms), "Second partial frame expired on the first frame's deadline");
        peer.drain_until_closed();
        const auto log = hub.stop();
        expect_counters(log, 1, 1);
        contains(log, "Security stopped; rejected=0 closed=1");
    }
    for (const auto& [frame, discard] : {std::pair{"1", "5"}, std::pair{"5", "1"}}) {
        SecurityHub hub(binary, {"--listen", "127.0.0.1:0", "--partial-frame-timeout", frame, "--discard-timeout",
                                 discard, "--idle-timeout", "10", "--log-connections", "on"});
        auto peer = hub.connect();
        const auto start = std::chrono::steady_clock::now();
        peer.write(std::string(16385, 'x'));
        contains(peer.drain_until_closed(), "ISTA 240 ");
        require(std::chrono::steady_clock::now() - start >= 800ms, "Oversize discard expired too early");
        const auto log = hub.stop();
        expect_counters(log, 0, 1);
        contains(log, "event=partial_frame_timeout");
        contains(log, "Security stopped; rejected=0 closed=1");
    }
    {
        AdcHub hub(binary, openssl, "dc24h-security-deadline", {
            .log_connections = true,
            .network_settings = "idle_timeout=10\n",
            .extra_sections = "[security]\ntls_handshake_timeout=1\n",
        });
        {
            AdcPeer slow(hub.connect_socket(true, 4s));
            const auto start = std::chrono::steady_clock::now();
            slow.write("\x16\x03");
            std::this_thread::sleep_for(450ms);
            slow.write("\x03");
            slow.drain_until_closed();
            require(std::chrono::steady_clock::now() - start < 2500ms, "TLS handshake deadline slipped");
        }
        auto healthy = hub.connect(true);
        healthy->send("HSUP ADBASE");
        healthy->finish_tls();
        const auto log = hub.stop();
        contains(log, "event=handshake_timeout");
        contains(log, "handshakes=1 incomplete=1");
        contains(log, "Security stopped; rejected=0 closed=1");
    }
}

void configuration(const char* binary, const fs::path& example) {
    const auto shipped = capture({binary, "--config", example.string(), "--check-config"}, 3s);
    shipped.expect(0);
    contains(shipped.out, "Configuration OK");
    require(shipped.err.empty(), "Shipped example produced a diagnostic");

    const TestDirectory directory("dc24h-security-config");
    const auto ini = directory.path / "hub.ini";
    const Arguments check{binary, "--config", ini.string(), "--check-config"};
    write_private_file(ini, "[network]\nlisten=127.0.0.1:0\n[security]\n"
                            "max_connections_per_ip=2\nmax_accepts_per_minute=4\nmax_frames_per_second=2\n"
                            "max_invalid_frames=2\ntls_handshake_timeout=2\npartial_frame_timeout=2\ndiscard_timeout=3\n");
    capture(append(check, {"--frames-per-second", "3"}), 3s).expect(0);
    {
        SecurityHub hub(binary, {"--config", ini.string(), "--frames-per-second", "3", "--discard-timeout", "2"});
        auto peer = hub.connect();
        peer.write(four_frames);
        peer.drain_until_closed();
        const auto log = hub.stop();
        expect_counters(log, 3, 0);
        contains(log, "frames_per_second=3");
        contains(log, "discard_timeout_seconds=2");
    }
    write_private_file(ini, "[security]\nmax_invalid_frames=SECRET_VALUE\n");
    const auto bad = capture(check, 3s);
    bad.expect(2);
    excludes(bad.err, "SECRET_VALUE");
    for (const std::string setting : {"accept_attempt_burst=0", "tls_starts_per_second=100001",
             "input_byte_burst=16384", "parser_work_burst=65599", "ipv6_48_enabled=yes", "ipv6_64_max_pending=65536"}) {
        write_private_file(ini, "[security]\n" + setting + '\n');
        capture(check, 3s).expect(2);
    }

    constexpr std::pair<const char*, unsigned> limits[]{
        {"--max-per-ip", 65535}, {"--accepts-per-minute", 100000}, {"--frames-per-second", 100000},
        {"--max-invalid-frames", 65535}, {"--partial-frame-timeout", 3600}, {"--discard-timeout", 3600},
        {"--tls-handshake-timeout", 3600},
    };
    for (const auto& [option, maximum] : limits) {
        for (const auto& value : {std::string("0"), std::string("-1"), std::to_string(maximum + 1),
                                  std::string("1x"), std::string{}}) {
            capture({binary, option, value, "--check-config"}, 3s).expect(2);
        }
        capture({binary, option, std::to_string(maximum), "--check-config"}, 3s).expect(0);
    }
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 4, "Expected the hub, OpenSSL and the shipped example INI");
        ::signal(SIGPIPE, SIG_IGN);
        admission_limits(argv[1], argv[2]);
        frame_limits(argv[1]);
        transport_deadlines(argv[1], argv[2]);
        configuration(argv[1], argv[3]);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
