#include "adc_process_test_hub.hpp"
#include "process_test_command.hpp"

#include <iostream>
#include <sys/socket.h>

namespace {
using namespace process_test;
constexpr std::string_view greeting = "HSUP ADBASE ADTIGR\n";

AdcHub make_hub(const char* binary, const char* openssl, std::string settings) {
    return AdcHub(binary, openssl, "dc24h-negotiation", {
        .log_connections = true,
        .extra_sections = "[security]\nmax_frames_per_second=100000\n" + settings
    });
}

void half_close(int socket) {
    require(::shutdown(socket, SHUT_WR) == 0, "Cannot half-close negotiation socket");
}

void expect_budget_status(AdcPeer& peer, bool identity = false) {
    const std::string reason = identity ? R"(Identity\sverification\srate\slimit\sexceeded)"
                                        : R"(Negotiation\sresource\slimit\sexceeded)";
    require(!identity || !peer.sid.empty(), "Identity limit fixture has no SID");
    expect_line(peer, "ISTA 240 " + reason);
    if (!peer.sid.empty()) {
        expect_line(peer, "IQUI " + peer.sid + " MS" + reason);
    }
    peer.expect_eof();
}

void pending_slots(const char* binary, const char* openssl) {
    auto hub = make_hub(binary, openssl, "max_pending_logins=2\nmax_pending_per_ip=1\n");
    AdcPeer first(hub.connect_socket(false));
    require(AdcPeer(hub.connect_socket(true)).drain_until_closed().empty(), "TLS socket evaded per-IP pending cap");
    AdcPeer stalled(hub.connect_socket(true, 3s, "127.0.0.2"));
    wait_for([&] { return count_text(hub.log(), "event=accepted") == 2; }, 5s, "Stalled TLS socket was not accepted");
    require(AdcPeer(hub.connect_socket(false, 3s, "127.0.0.3")).drain_until_closed().empty(),
            "ADC socket evaded global pending cap");
    half_close(first.socket());
    first.expect_eof();

    auto waiting = hub.connect();
    waiting->handshake();
    require(AdcPeer(hub.connect_socket(false)).drain_until_closed().empty(), "Identifying ADC peer released its slot");
    half_close(waiting->socket());
    waiting->drain_until_closed();
    half_close(stalled.socket());
    stalled.drain_until_closed();
    auto healthy = hub.connect(true);
    healthy->login("Ready", 1);
    auto other = hub.connect(false, "127.0.0.2");
    other->login("Other", 2);
    expect_prefix(*healthy, "BINF " + other->sid);
    healthy->send("BINF " + healthy->sid + " DEAlive");
    contains(healthy->line(), "DEAlive");
    const auto log = hub.stop();
    contains(log, "rejected=3");
    expect_private_values_absent(log, {"127.0.0.2", "127.0.0.3"});
}

void tls_slot(const char* binary, const char* openssl) {
    auto hub = make_hub(binary, openssl, "max_tls_handshakes=1\nmax_tls_handshakes_per_ip=1\nmax_pending_logins=4\n");
    auto first = hub.connect(true);
    first->handshake();
    auto second = hub.connect(true);
    second->handshake();
    first->finish_tls();
    second->finish_tls();
    contains(hub.stop(), "handshakes=2 incomplete=0");
}

void cumulative_budgets(const char* binary, const char* openssl, bool encrypted) {
    {
        auto hub = make_hub(binary, openssl, "max_login_bytes=32\n");
        auto peer = hub.connect(encrypted);
        peer->write(std::string(32, 'x'));
        require(!peer->input_ready(50ms), "Exact byte budget was rejected");
        peer->write("x");
        expect_budget_status(*peer);
        const auto log = hub.stop();
        contains(log, "event=negotiation_limit");
        contains(log, "invalid_frames=0");
    }
    {
        auto hub = make_hub(binary, openssl, "max_login_frames=4\n");
        auto peer = hub.connect(encrypted);
        peer->handshake();
        peer->write("\n\n\n");
        // The lifetime budget must survive a full frame-rate window.
        std::this_thread::sleep_for(1050ms);
        require(!peer->input_ready(0ms), "Exact frame budget was rejected");
        peer->write("\n");
        expect_budget_status(*peer);
        contains(hub.stop(), "event=negotiation_limit");
    }
}

void closing_input_stays_bounded(const char* binary, const char* openssl, bool encrypted) {
    constexpr std::string_view status = "HSTA 299 Login\\scancelled\n";
    for (const bool limit_frames : {false, true}) {
        const auto settings = limit_frames ? "max_login_frames=2\n"
            : "max_login_bytes=" + std::to_string(greeting.size() + status.size() + 1) + '\n';
        auto hub = make_hub(binary, openssl, settings);
        auto peer = hub.connect(encrypted);
        peer->handshake();
        peer->write(std::string(status) + "\n\n");
        peer->expect_eof();
        const auto log = hub.stop();
        contains(log, "event=peer_status");
        contains(log, "Security stopped; rejected=0 closed=1\n");
        contains(log, "ADC stopped; frames=2 unknown_commands=0 invalid_frames=0 keepalives=" +
                      std::string(limit_frames ? "0\n" : "1\n"));
    }
}

void ready_releases_budget(const char* binary, const char* openssl) {
    AdcPeer sample{Fd{}};
    sample.sid = "AAAB";
    const auto size = greeting.size() + sample.identity("Exact", adc_identity(3)).size() + 1;
    auto hub = make_hub(binary, openssl, "max_login_bytes=" + std::to_string(size) +
                        "\nmax_login_frames=2\nmax_pending_logins=1\n");
    auto first = hub.connect(true);
    first->login("Exact", 3, {.fragmented = true});
    first->write(std::string(100, '\n'));
    first->send("BINF " + first->sid + " DEAfterReady");
    contains(first->line(), "DEAfterReady");
    auto second = hub.connect();
    second->login("Other", 4);
    expect_prefix(*first, "BINF " + second->sid);
    excludes(hub.stop(), "event=negotiation_limit");
}

void identity_budget(const char* binary, const char* openssl) {
    auto hub = make_hub(binary, openssl, "max_identity_checks_per_minute=1\nmax_identity_checks_per_second=100000\n");
    auto owner = hub.connect();
    owner->login("Owner", 1);
    for (bool encrypted : {false, true}) {
        auto denied = hub.connect(encrypted);
        denied->handshake();
        auto identity = adc_identity(2);
        identity.cid = adc_identity(3).cid;
        denied->send(denied->identity("Denied", identity));
        expect_budget_status(*denied, true);
    }
    auto other = hub.connect(true, "127.0.0.2");
    other->login("Other", 2);
    expect_prefix(*owner, "BINF " + other->sid);
    const auto sid = owner->sid;
    owner.reset();
    expect_line(*other, "IQUI " + sid);
    auto again = hub.connect();
    again->handshake();
    again->send(again->identity("Owner", adc_identity(1)));
    expect_budget_status(*again, true);
    other->send("BINF " + other->sid + " DEUnaffected");
    contains(other->line(), "DEUnaffected");
    const auto log = hub.stop();
    require(count_text(log, "event=identity_limit") == 3, "Missing identity limit events");
    expect_private_values_absent(log, {adc_identity(1).pid, adc_identity(2).pid, "Denied", "127.0.0.2"});
}

void invalid_limits(const char* binary) {
    const TestDirectory directory("dc24h-negotiation-check");
    const auto ini = directory.path / "hub.ini";
    for (const std::string key : {"max_pending_logins", "max_pending_per_ip", "max_tls_handshakes",
                                  "max_tls_handshakes_per_ip", "max_login_bytes", "max_login_frames",
                                  "max_identity_checks_per_minute", "max_identity_checks_per_second"}) {
        for (const char* value : {"0", "-1", "999999999999999999999"}) {
            write_private_file(ini, "[security]\n" + key + '=' + value + '\n');
            const auto checked = capture({binary, "--config", ini.string(), "--check-config"}, 3s);
            require(checked.status == 2, "Invalid setting accepted: " + key + '=' + value);
            excludes(checked.err, " listening on ");
        }
    }
}
} // namespace

int main(int argc, char** argv) try {
    require(argc == 3, "Usage: negotiation_process_tests HUB OPENSSL");
    pending_slots(argv[1], argv[2]);
    tls_slot(argv[1], argv[2]);
    cumulative_budgets(argv[1], argv[2], false);
    cumulative_budgets(argv[1], argv[2], true);
    closing_input_stays_bounded(argv[1], argv[2], false);
    closing_input_stays_bounded(argv[1], argv[2], true);
    ready_releases_budget(argv[1], argv[2]);
    identity_budget(argv[1], argv[2]);
    invalid_limits(argv[1]);
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
