#include "user_process_test_support.hpp"

namespace {
using namespace process_test;

void check_sessions(const char* binary, const char* openssl) {
    AdcHub hub(binary, openssl, "dc24h-session", {.log_connections = true,
        .extra_sections = "[security]\nmax_pending_logins=1\n"});
    auto first = hub.connect();
    first->handshake();
    AdcPeer(hub.connect_socket(true)).expect_eof();
    first->send(first->identity("SameIdentity", adc_identity(1)));
    first->read_roster();
    first->read_welcome("SameIdentity");
    const auto second = hub.connect(true);
    second->login("TLSUser", 2);
    expect_prefix(*first, "BINF " + second->sid + ' ');
    const auto old_sid = first->sid;
    first.reset();
    expect_line(*second, "IQUI " + old_sid);
    const auto replacement = hub.connect();
    replacement->login("SameIdentity", 1);
    expect_prefix(*second, "BINF " + replacement->sid + ' ');
    require(old_sid != replacement->sid, "Session reused the departed SID");
    second->send("HSTA 200 PrivateReason");
    second->expect_eof();
    expect_line(*replacement, "IQUI " + second->sid);
    {
        AdcPeer invalid(hub.connect_socket(true));
        invalid.send("NOT_TLS");
        invalid.drain_until_closed();
    }
    const auto fresh = hub.connect(true);
    fresh->login("TLSUser", 2);
    expect_prefix(*replacement, "BINF " + fresh->sid + ' ');
    AdcPeer waiting(hub.connect_socket(true));
    wait_for([&] { return count_text(hub.log(), "event=accepted") == 6; }, 3s, "Shutdown fixture did not accept six sockets");
    const auto log = hub.stop();
    const ConnectionEvents records(log);
    records.expect_one_departure_per_connection(6);
    require(std::ranges::is_sorted(records.accepted), "Accepted connection identifiers are not ordered");
    unsigned ready = 0;
    for (const auto& [id, events] : records.by_id) {
        const auto login = std::ranges::count(events, "login_ready");
        require(login <= 1, "Duplicate readiness for connection " + std::to_string(id));
        if (login) {
            ++ready;
            require(events.size() == (std::ranges::find(events, "tls_ready") == events.end() ? 3u : 4u),
                    "Unexpected ready connection events");
        } else {
            require(events.size() == 2, "Pending connection emitted application events");
        }
        const std::array<std::string_view, 6> terminal{"peer_closed", "tls_read_error", "tls_closed",
            "peer_status", "tls_handshake_failed", "shutdown"};
        require(std::ranges::find(terminal, events.back()) != terminal.end(), "Invalid session terminal event");
    }
    require(ready == 4, "Unexpected count of ready connections");
    contains(log, "event=peer_status");
    contains(log, "event=tls_handshake_failed");
    waiting.expect_eof();
    expect_private_values_absent(log, {"SameIdentity", "TLSUser", "PrivateReason"});
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, check_sessions);
}
