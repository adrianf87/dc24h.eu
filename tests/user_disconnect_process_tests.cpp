#include "tls_support.hpp"
#include "user_process_test_support.hpp"

namespace {
using namespace process_test;

void check_departures(const char* binary, const char* openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-disconnect", {.log_connections = true, .network_settings = "max_connections=3\n",
        .extra_sections = "[security]\nmax_pending_logins=1\nmax_connections_per_ip=3\n"});
    const auto watcher = hub.connect(!encrypted);
    watcher->login("Watcher", 1);
    constexpr int cycles = 8;
    for (int cycle = 0; cycle < cycles; ++cycle) {
        auto owner = hub.connect(encrypted);
        owner->login("ReuseIdentity", 2);
        expect_prefix(*watcher, "BINF " + owner->sid + ' ');
        const auto sid = owner->sid;
        switch (cycle % 4) {
        case 0:
            owner.reset();
            break;
        case 1:
            owner->reset_on_close();
            owner.reset();
            break;
        case 2:
            owner->send("HSTA 299 PrivateDepartureReason");
            owner->expect_eof();
            break;
        case 3:
            owner->send("BINF " + sid + " SS-1");
            expect_prefix(*owner, "ISTA 243 ");
            expect_quit(*owner, sid);
            owner->expect_eof();
            break;
        }
        expect_line(*watcher, "IQUI " + sid);
        {
            AdcPeer invalid(hub.connect_socket(true));
            invalid.send("NOT_TLS");
            expect_fatal_tls_alert_or_eof(invalid.drain_until_closed());
        }
        const auto fence = "BINF " + watcher->sid + " DEFence";
        watcher->send(fence);
        expect_line(*watcher, fence);
    }
    const auto final = hub.connect(encrypted);
    final->login("ReuseIdentity", 2);
    expect_prefix(*watcher, "BINF " + final->sid + ' ');
    AdcPeer waiting(hub.connect_socket(true));
    wait_for([&] { return count_text(hub.log(), "event=accepted") == 2 * cycles + 3; }, 3s,
             "Unexpected accepted connections before shutdown");
    const auto log = hub.stop();
    watcher->expect_eof();
    final->expect_eof();
    waiting.expect_eof();
    ConnectionEvents(log).expect_one_departure_per_connection(2 * cycles + 3);
    require(count_text(log, "event=login_ready") == cycles + 2, "Unexpected ready connection count");
    expect_private_values_absent(log, {"PrivateDepartureReason", "ReuseIdentity"});
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const auto* binary, const auto* openssl) {
        for (const bool encrypted : {false, true}) {
            check_departures(binary, openssl, encrypted);
        }
    });
}
