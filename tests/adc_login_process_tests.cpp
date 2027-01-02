#include "adc_process_test_peer.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>

#include <iostream>
#include <regex>
#include <thread>
#include <utility>

namespace {
using namespace process_test;
using Clock = std::chrono::steady_clock;

struct TestTools {
    std::string hub;
    std::string openssl;
};

enum class Transport { adc, adcs, tls12, tls13 };

struct HubOptions {
    unsigned idle_timeout = 120;
    unsigned max_connections = 1024;
    std::string_view security = {};
};

#include "adc_login_process_tests_deadline_scenarios.inc"

void mixed_transport_presence_and_reconnect(const TestTools& tools) {
    Hub hub(tools);
    auto first = std::make_optional(hub.peer());
    first->login("Żółw", 1, {.fragmented = true});
    auto second = hub.peer(Transport::adcs);
    const auto listing = second.login("Second", 2, {.fragmented = true});
    require(first->sid != second.sid, "Duplicate peer SID");
    require(listing.size() == 9 && listing[1].starts_with("BINF " + first->sid + ' '),
            "Missing ADC peer in the ADCS roster");
    expect_prefix(*first, "BINF " + second.sid + ' ');

    first->send("BINF " + first->sid + " NIrenamed DE XX");
    const auto update = first->line();
    expect_line(second, update);
    require(contains(update, " NIrenamed") && contains(update, " DE") && !contains(update, "XX"),
            "Incorrect presence update");

    const auto departed = first->sid;
    first.reset();
    expect_line(second, "IQUI " + departed);
    auto replacement = hub.peer();
    replacement.login("renamed", 1);
    expect_prefix(second, "BINF " + replacement.sid + ' ');
    const auto chat = "BMSG " + replacement.sid + " PendingChat";
    replacement.send(chat);
    expect_line(replacement, chat);
    expect_line(second, chat);

    const auto logs = hub.stop();
    require(occurrences(logs, "event=login_ready") == 3, "Incorrect ready event count");
    for (const auto& value : {std::string("PrivateUnknown"), std::string("PendingChat"),
                              adc_identity(1).pid, adc_identity(2).pid}) {
        require(!contains(logs, value), "Connection log exposed private ADC data");
    }
}

void dcpp_shaped_guest_has_no_operator_rights(const TestTools& tools, Transport transport) {
    Hub hub(tools);
    auto observer = hub.peer(transport == Transport::adc ? Transport::adcs : Transport::adc);
    observer.login("Observer", 31);
    auto client = hub.peer(transport);
    client.handshake();
    auto identity = client.identity("DCPlusPlus", adc_identity(32));
    constexpr std::string_view private_field = " XXPrivateUnknown";
    identity.insert(identity.size() - private_field.size(), " APDC++ VE0.9.20 LOpl_PL CT1 SUADCS,TCP4");
    client.send(identity);
    expect_prefix(client, "IINF CT32");
    expect_prefix(client, "BINF " + observer.sid);
    require(contains(client.line(), " CT23"), "Missing bot client type");
    const auto own = client.line();
    require(own.starts_with("BINF " + client.sid + ' '), "Missing guest INF");
    for (const auto* field : {" APDC++", " VE0.9.20", " LOpl_PL", " CT1", " SUADCS,TCP4"}) {
        require(contains(own, field), "Missing guest field " + std::string(field));
    }
    require(!contains(own, " PD") && !contains(own, " XX"), "Guest INF exposed a private field");
    client.read_welcome("DCPlusPlus");
    expect_line(observer, own);

    client.send("BINF " + client.sid + " CT4 APDC++");
    expect_prefix(client, "ISTA 243 ");
    expect_prefix(client, "IQUI " + client.sid);
    expect_line(observer, "IQUI " + client.sid);
    hub.stop();
}

void failed_login_preserves_identity(const TestTools& tools) {
    Hub hub(tools);
    auto owner = hub.peer();
    owner.login("Owner", 1);

    struct RefusedLogin {
        const char* nick;
        unsigned seed;
        const char* status;
    };
    constexpr RefusedLogin collisions[]{{"Owner", 2, "222"}, {"Other", 1, "224"}, {"dc24h.eu", 3, "222"}};
    for (const auto transport : {Transport::adc, Transport::adcs}) {
        for (const auto& test : collisions) {
            auto peer = hub.peer(transport);
            peer.handshake();
            peer.send(peer.identity(test.nick, adc_identity(test.seed)));
            expect_prefix(peer, std::string("ISTA ") + test.status + ' ');
            expect_prefix(peer, "IQUI " + peer.sid + ' ');
            peer.expect_eof();
        }

        // Invalid PID/CID takes precedence even when a nickname or CID collides.
        for (const auto& [nick, wrong_seed] : {std::pair{"Bad", 4u}, {"Owner", 4u}, {"Bad", 1u}}) {
            auto peer = hub.peer(transport);
            peer.handshake();
            auto identity = adc_identity(3);
            identity.cid = adc_identity(wrong_seed).cid;
            peer.send(peer.identity(nick, identity));
            expect_prefix(peer, "ISTA 227 ");
            expect_prefix(peer, "IQUI " + peer.sid + ' ');
            peer.expect_eof();
        }
    }

    owner.send("BINF " + owner.sid + " DEStillHere");
    require(contains(owner.line(), "DEStillHere"), "Failed guest was announced before the owner's echo");
    auto wrong_sid = hub.peer();
    wrong_sid.handshake();
    wrong_sid.send("BINF AAAA NIspoof");
    expect_prefix(wrong_sid, "ISTA 243 ");
    auto early = hub.peer();
    early.send("BMSG AAAB premature");
    expect_prefix(early, "ISTA 244 ");
    require(occurrences(hub.stop(), "event=login_ready") == 1, "Only the owner should be logged in");
}

void negotiation_refuses_duplicate_sup_and_preauth(const TestTools& tools, Transport transport) {
    Hub hub(tools);
    for (const bool duplicate_sup : {true, false}) {
        auto peer = hub.peer(transport);
        peer.handshake();
        peer.send(duplicate_sup ? "HSUP ADBASE ADTIGR" : "BMSG " + peer.sid + " preauth");
        expect_prefix(peer, "ISTA 244 ");
        expect_prefix(peer, "IQUI " + peer.sid + ' ');
        peer.expect_eof();
    }
    auto no_hash = hub.peer(transport);
    no_hash.send("HSUP ADBASE");
    expect_prefix(no_hash, "ISTA 247 ");
    no_hash.expect_eof();

    auto healthy = hub.peer(transport);
    healthy.login("ŻółwBezpieczny", 172);
    const auto logs = hub.stop();
    require(occurrences(logs, "event=login_ready") == 1, "Only the Unicode guest should be logged in");
    require(!contains(logs, "ŻółwBezpieczny") && !contains(logs, adc_identity(172).pid),
            "Connection log exposed the Unicode nickname or PID");
}

void absolute_login_deadline_ignores_keepalives(const TestTools& tools) {
    Hub hub(tools, {.security = "login_timeout=1\noutput_timeout=1\n"});
    for (const bool identify : {false, true}) {
        auto peer = hub.peer();
        if (identify) {
            peer.handshake();
        }
        const auto started = Clock::now();
        for (unsigned index = 0; index < 4; ++index) {
            peer.send("");
            std::this_thread::sleep_for(200ms);
        }
        expect_prefix(peer, "ISTA 240 ");
        if (identify) {
            expect_prefix(peer, "IQUI " + peer.sid + ' ');
        }
        peer.expect_eof();
        require(Clock::now() - started < 2500ms, "Keepalives extended the absolute login deadline");
    }
    auto healthy = hub.peer(Transport::adcs);
    healthy.login("Healthy", 5);
    require(occurrences(hub.stop(), "event=login_timeout") == 2, "Expected two login timeouts");
}

constexpr HubOptions slow_reader_options{
    .security = "output_timeout=1\nframe_burst=4096\ninput_byte_burst=8388608\n"
                "ip_input_byte_burst=8388608\nparser_work_burst=33554432\n"
};

void fill_slow_reader(Hub& hub, AdcPeer& slow, const std::string& nick, unsigned seed,
                      long timeout_microseconds, char payload_char) {
    const int size = 1024;
    require(::setsockopt(slow.socket(), SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) == 0,
            "Cannot restrict the slow peer's receive buffer");
    slow.login(nick, seed);
    const timeval timeout{0, timeout_microseconds};
    require(::setsockopt(slow.socket(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
            "Cannot set the slow peer's write timeout");
    // STA traffic queues a public echo; this client never drains those replies.
    const auto frame = "BSTA " + slow.sid + " 199 " + std::string(2048, payload_char) + '\n';
    std::string wire;
    wire.reserve(frame.size() * 2000);
    for (unsigned index = 0; index < 2000; ++index) {
        wire += frame;
    }
    try {
        slow.write(wire);
    } catch (const std::runtime_error&) {
        // The slow write can time out or encounter a reset as the hub closes it.
    }
    hub.wait_for([](const std::string& logs) {
        return contains(logs, "event=output_limit") || contains(logs, "event=output_timeout");
    }, "Missing slow reader output limit or timeout");
}

void slow_reader_cannot_starve_login_or_shutdown(const TestTools& tools, Transport transport) {
    Hub hub(tools, slow_reader_options);
    auto slow = hub.peer(transport);
    fill_slow_reader(hub, slow, "Slow", 7, 500000, 'x');
    auto healthy = hub.peer();
    healthy.login("Healthy", 8);
    require(contains(hub.stop(), "event=login_ready"), "Missing ready event");
}

double process_cpu_seconds(pid_t pid) {
    const auto record = read_file("/proc/" + std::to_string(pid) + "/stat");
    // Linux stat field 3 follows the final parenthesis of the process name.
    const auto end = record.rfind(") ");
    require(end != record.npos, "Invalid process stat record");
    std::istringstream fields(record.substr(end + 2));
    std::string field;
    for (unsigned number = 3; number < 14; ++number) {
        require(static_cast<bool>(fields >> field), "Incomplete process stat record");
    }
    unsigned long user = 0;
    unsigned long system = 0;
    require(static_cast<bool>(fields >> user >> system), "Missing CPU ticks in process stat record");
    const auto ticks_per_second = ::sysconf(_SC_CLK_TCK);
    require(ticks_per_second > 0, "Invalid process clock frequency");
    return static_cast<double>(user + system) / static_cast<double>(ticks_per_second);
}

void slow_reader_releases_budget_and_preserves_fairness(const TestTools& tools, Transport transport) {
    Hub hub(tools, slow_reader_options);
    const auto cpu_before = process_cpu_seconds(hub.pid());
    auto slow = hub.peer(transport);
    fill_slow_reader(hub, slow, "BudgetSlow", 160, 250000, 'Z');
    auto fast = hub.peer(transport);
    fast.login("BudgetFast", 161);
    auto second = hub.peer(transport);
    second.login("BudgetSecond", 162);
    expect_prefix(fast, "BINF " + second.sid + ' ');

    const auto started = Clock::now();
    for (unsigned index = 0; index < 8; ++index) {
        const auto frame = "BSTA " + fast.sid + " 000 FairProbe" + std::to_string(index);
        fast.send(frame);
        expect_line(fast, frame);
        expect_line(second, frame);
    }
    require(Clock::now() - started < 5s, "Healthy peers exceeded the fairness deadline");
    require(rss_kib(hub.pid()) < 256 * 1024, "Synthetic 3-peer RSS exceeded 256 MiB");
    require(process_cpu_seconds(hub.pid()) - cpu_before <= 12.0, "Synthetic overload exceeded 12 CPU seconds");
    hub.stop();
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 3) {
        std::cerr << "Expected the hub and OpenSSL executables\n";
        return 1;
    }
    ::signal(SIGPIPE, SIG_IGN);
    const TestTools tools{argv[1], argv[2]};
    bool passed = true;
    const auto run = [&](std::string_view name, auto test, auto... args) {
        try {
            test(tools, args...);
            std::cout << name << " passed\n";
        } catch (const std::exception& error) {
            std::cerr << name << " failed. " << error.what() << '\n';
            passed = false;
        }
    };

    run("Fragmented malformed frames over ADC", fragmented_malformed_frames, Transport::adc);
    run("Fragmented malformed frames over TLS 1.2", fragmented_malformed_frames, Transport::tls12);
    run("Fragmented malformed frames over TLS 1.3", fragmented_malformed_frames, Transport::tls13);
    run("ADCS idle deadline", adcs_idle_deadline);
    run("Outbound activity keeps readers connected", outbound_activity_keeps_readers_connected);
    run("Idle off preserves the other deadlines", idle_off_preserves_other_deadlines);
    run("Mixed transport presence and reconnect", mixed_transport_presence_and_reconnect);
    run("Failed login preserves identity", failed_login_preserves_identity);
    run("Absolute login deadline ignores keepalives", absolute_login_deadline_ignores_keepalives);

    for (const auto transport : {Transport::adc, Transport::adcs}) {
        const std::string suffix = transport == Transport::adc ? " over ADC" : " over ADCS";
        run("Complete frames before TCP FIN" + suffix, complete_frames_before_fin, transport);
        run("DC++-shaped guest lacks operator rights" + suffix, dcpp_shaped_guest_has_no_operator_rights, transport);
        run("Invalid negotiation and pre-auth traffic" + suffix, negotiation_refuses_duplicate_sup_and_preauth, transport);
        run("Slow reader cannot starve login or shutdown" + suffix,
            slow_reader_cannot_starve_login_or_shutdown, transport);
        run("Slow reader releases budgets and preserves fairness" + suffix,
            slow_reader_releases_budget_and_preserves_fairness, transport);
    }
    return passed ? 0 : 1;
}
