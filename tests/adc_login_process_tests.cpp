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

bool contains(std::string_view text, std::string_view value) {
    return text.find(value) != text.npos;
}

std::size_t occurrences(std::string_view log, std::string_view event) {
    std::size_t count = 0;
    for (auto index = log.find(event); index != log.npos; index = log.find(event, index + event.size())) {
        ++count;
    }
    return count;
}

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

class Hub {
public:
    explicit Hub(const TestTools& tools, HubOptions options = {}) {
        const auto ini = directory_.path / "hub.ini";
        create_loopback_certificate(tools.openssl, cert_, directory_.path / "private.pem",
                                    directory_.path / "openssl.log");
        write_private_file(ini, "[network]\nlisten=127.0.0.1:0\nadcs_listen=127.0.0.1:0\nidle_timeout=" +
                                std::to_string(options.idle_timeout) + "\nmax_connections=" +
                                std::to_string(options.max_connections) + "\n"
                                "[tls]\ncertificate=certificate.pem\nprivate_key=private.pem\n"
                                "[security]\nmax_connections_per_ip=32\nmax_accepts_per_minute=256\n"
                                "max_frames_per_second=100000\n" + std::string(options.security));
        const Fd input(::open("/dev/null", O_RDONLY | O_CLOEXEC));
        const Fd output(::open(output_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        const Fd log(::open(log_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        child_ = std::make_unique<Child>(
            std::vector<std::string>{tools.hub, "--config", ini.string(), "--log-connections", "on"},
            input.get(), output.get(), log.get());

        static const std::regex adc(R"(Network listening on 127\.0\.0\.1:([0-9]+)\n)");
        static const std::regex adcs(R"(ADCS listening on 127\.0\.0\.1:([0-9]+)\n)");
        wait_for([&](const std::string& logs) {
            std::smatch plain, secure;
            if (std::regex_search(logs, plain, adc) && std::regex_search(logs, secure, adcs)) {
                plain_port_ = parse_port(plain);
                tls_port_ = parse_port(secure);
                return true;
            }
            return false;
        }, "ADC and ADCS listeners did not start");
    }

    AdcPeer peer(Transport transport = Transport::adc) const {
        if (transport == Transport::adc) {
            return AdcPeer(connect(plain_port_, 3));
        }
        auto tls = trust_loopback_certificate(cert_);
        if (transport != Transport::adcs) {
            const auto version = transport == Transport::tls12 ? TLS1_2_VERSION : TLS1_3_VERSION;
            require(SSL_CTX_set_min_proto_version(tls.get(), version) == 1 &&
                    SSL_CTX_set_max_proto_version(tls.get(), version) == 1, "Cannot pin TLS fixture version");
        }
        // The TLS 1.2 idle test requires the server's close_notify alert.
        if (transport != Transport::tls12) {
            SSL_CTX_set_options(tls.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);
        }
        return AdcPeer(connect(tls_port_, 3), &tls);
    }

    AdcPeer half_open_adcs() const { return AdcPeer(connect(tls_port_, 4)); }
    pid_t pid() const { return child_->pid(); }

    void wait_for(const auto& condition, std::string_view failure) const {
        const auto deadline = Clock::now() + 5s;
        do {
            const auto logs = read_file(log_);
            require(!child_->poll(), "Fixture hub exited during test\n" + logs);
            if (condition(logs)) {
                return;
            }
            std::this_thread::sleep_for(10ms);
        } while (Clock::now() < deadline);
        throw std::runtime_error(std::string(failure) + '\n' + read_file(log_));
    }

    std::string stop() {
        const auto started = Clock::now();
        child_->signal(SIGTERM, "ADC login fixture hub");
        const auto status = child_->wait(2s, "ADC login fixture hub shutdown");
        const auto logs = read_file(log_);
        require(status == 0, "Fixture hub shutdown failed\n" + logs);
        require(Clock::now() - started < 2s, "Fixture hub shutdown exceeded two seconds");
        require(read_file(output_).empty(), "Fixture hub wrote to stdout");
        require(occurrences(logs, "Core stopped") == 1, "Expected one core shutdown");
        require(contains(logs, "Network stopped; all TCP sockets closed"), "Missing network shutdown");
        return logs;
    }

private:
    static unsigned parse_port(const std::smatch& match) {
        const auto port = std::stoul(match[1].str());
        require(port > 0 && port <= 65535, "Invalid loopback listener port");
        return static_cast<unsigned>(port);
    }

    static Fd connect(unsigned port, long seconds) {
        Fd socket(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        require(socket.get() >= 0, "Cannot open loopback fixture socket");
        const timeval timeout{seconds, 0};
        require(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
                ::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
                "Cannot set fixture socket timeouts");
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_port = htons(static_cast<std::uint16_t>(port));
        endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        require(::connect(socket.get(), reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) == 0,
                "Cannot connect to fixture socket");
        return socket;
    }

    const TestDirectory directory_{"dc24h-login"};
    const fs::path cert_ = directory_.path / "certificate.pem";
    const fs::path output_ = directory_.path / "hub.out";
    const fs::path log_ = directory_.path / "hub.log";
    std::unique_ptr<Child> child_;
    unsigned plain_port_ = 0;
    unsigned tls_port_ = 0;
};

void fragmented_malformed_frames(const TestTools& tools, Transport transport) {
    Hub hub(tools);
    auto receiver = hub.peer();
    receiver.login("RecoveryPeer", 61);
    auto sender = hub.peer(transport);
    sender.write_fragmented("HSUP ADwrong\nHMSG hi invalidTail\n", 3);
    sender.login("Recovered", 62, {.fragmented = true});
    expect_prefix(receiver, "BINF " + sender.sid + ' ');

    sender.send("BXYZ " + sender.sid + " unknown");
    expect_prefix(sender, "ISTA 125 ");
    const auto chat = "DMSG " + sender.sid + ' ' + receiver.sid + " Recovered";
    sender.write("BMSG " + sender.sid + " bad\\q\n" + chat + '\n');
    expect_line(receiver, chat);
    const auto reply = "DMSG " + receiver.sid + ' ' + sender.sid + " Acknowledged";
    receiver.send(reply);
    expect_line(sender, reply);
    require(contains(hub.stop(), "unknown_commands=1 invalid_frames=3"), "Incorrect parser counters");
}

void complete_frames_before_fin(const TestTools& tools, Transport transport) {
    Hub hub(tools);
    auto receiver = hub.peer();
    receiver.login("FinReceiver", 41);
    auto sender = hub.peer(transport);
    sender.login("FinSender", 42);
    expect_prefix(receiver, "BINF " + sender.sid + ' ');
    const auto extension = "BXYZ " + sender.sid + ' ' + std::string(2048, 'x') + '\n';
    const auto last = "DMSG " + sender.sid + ' ' + receiver.sid + " BeforeFin";
    std::string payload;
    for (unsigned index = 0; index < 40; ++index) {
        payload += extension;
    }
    // The final message follows several transport read turns.
    sender.write(payload + last + '\n');
    require(::shutdown(sender.socket(), SHUT_WR) == 0, "Cannot send TCP FIN");
    expect_line(receiver, last);
    expect_line(receiver, "IQUI " + sender.sid);
    require(contains(hub.stop(), "unknown_commands=40"), "Missing frames before TCP FIN");
}

void adcs_idle_deadline(const TestTools& tools) {
    Hub hub(tools, {.idle_timeout = 2});
    auto quiet = hub.peer(Transport::tls12);
    quiet.login("IdleQuiet", 40);
    auto active = hub.peer(Transport::adcs);
    active.login("IdleActive", 41);
    expect_prefix(quiet, "BINF " + active.sid + ' ');
    for (unsigned index = 0; index < 6; ++index) {
        active.send("");
        std::this_thread::sleep_for(400ms);
    }
    const std::string message = R"(Idle\sconnection\stimed\sout)";
    expect_line(quiet, "ISTA 230 " + message);
    expect_line(quiet, "IQUI " + quiet.sid + " MS" + message);
    quiet.expect_eof();
    // The observer receives IQUI after the quiet peer completes the TLS close.
    quiet.finish_tls();
    expect_line(active, "IQUI " + quiet.sid);

    std::this_thread::sleep_for(1s);
    const auto search = "BSCH " + active.sid + " ANneedle";
    active.send(search);
    expect_line(active, search);
    std::this_thread::sleep_for(1s);
    const auto chat = "BMSG " + active.sid + " StillActive";
    active.send(chat);
    expect_line(active, chat);
    const auto logs = hub.stop();
    require(contains(logs, "keepalives=6"), "Incorrect keepalive count");
    require(occurrences(logs, "event=idle_timeout") == 1, "Expected one idle timeout");
}

void outbound_activity_keeps_readers_connected(const TestTools& tools) {
    Hub hub(tools, {.idle_timeout = 2});
    std::vector<AdcPeer> peers;
    for (const auto transport : {Transport::adc, Transport::adcs, Transport::adc}) {
        const auto index = peers.size();
        auto peer = hub.peer(transport);
        peer.login("IdleReader" + std::to_string(index), 50 + static_cast<unsigned>(index));
        for (auto& observer : peers) {
            expect_prefix(observer, "BINF " + peer.sid + ' ');
        }
        peers.push_back(std::move(peer));
    }

    auto& sender = peers.back();
    for (unsigned index = 0; index < 8; ++index) {
        std::this_thread::sleep_for(350ms);
        const auto frame = "BMSG " + sender.sid + " Message" + std::to_string(index);
        sender.send(frame);
        for (auto& peer : peers) {
            expect_line(peer, frame);
        }
    }

    auto& secure = peers[1];
    const auto frame = "BMSG " + secure.sid + " StillConnected";
    secure.send(frame);
    for (auto& peer : peers) {
        expect_line(peer, frame);
    }
    require(!contains(hub.stop(), "event=idle_timeout"), "Active readers timed out");
}

void idle_off_preserves_other_deadlines(const TestTools& tools) {
    Hub hub(tools, {.idle_timeout = 0, .max_connections = 3,
                    .security = "tls_handshake_timeout=1\nlogin_timeout=2\npartial_frame_timeout=1\n"});
    auto ready = hub.peer(Transport::adcs);
    ready.login("IdleOffReady", 42);
    auto half_open = hub.half_open_adcs();
    auto pending = hub.peer(Transport::adcs);
    pending.handshake();
    auto overflow = hub.peer();
    overflow.expect_eof();
    half_open.expect_eof();
    expect_line(pending, R"(ISTA 240 Login\stimed\sout)");
    expect_prefix(pending, "IQUI " + pending.sid);
    pending.expect_eof();

    const auto chat = "BMSG " + ready.sid + " StillConnected";
    ready.send(chat);
    expect_line(ready, chat);
    ready.write("BSCH ");
    expect_line(ready, R"(ISTA 240 Incomplete\sframe\stimed\sout)");
    expect_prefix(ready, "IQUI " + ready.sid);
    ready.expect_eof();

    const auto logs = hub.stop();
    for (const auto* event : {"event=handshake_timeout", "event=login_timeout", "event=partial_frame_timeout"}) {
        require(occurrences(logs, event) == 1, "Incorrect event count for " + std::string(event));
    }
    require(contains(logs, "Network connection limit reached"), "Missing capacity rejection");
    require(!contains(logs, "event=idle_timeout"), "Idle timeout fired while disabled");
}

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
