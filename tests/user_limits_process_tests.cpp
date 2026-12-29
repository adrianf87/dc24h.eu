#include "user_process_test_support.hpp"

#include <set>

namespace {
using namespace process_test;
using Json = nlohmann::json;

AdcHubOptions options(int connections, int sessions, int users) {
    return {.api = true, .log_connections = true, .network_settings = "max_connections=" + std::to_string(connections) + '\n',
        .extra_sections = "[users]\nmax_sessions=" + std::to_string(sessions) + "\nmax_users=" + std::to_string(users) +
            "\n[security]\nmax_connections_per_ip=8\nmax_pending_logins=8\n"};
}

void check_effective_limits(const AdcHub& hub, int connections, int sessions, int users) {
    const auto session_limit = std::min(connections, sessions);
    contains(hub.log(), "max_connections=" + std::to_string(connections) + " max_sessions=" +
             std::to_string(session_limit) + " max_users=" + std::to_string(std::min(session_limit, users)));
    const auto capacity = hub.status().at("user_capacity");
    require(capacity.at("sessions").at("maximum") == session_limit &&
        capacity.at("global").at("maximum") == std::min(session_limit, users) &&
        capacity.at("global").at("reserved") == 0, "Startup capacity did not match the live limits");
}

Json wait_active(const AdcHub& hub, int expected) {
    Json result;
    wait_for([&] {
        const auto status = hub.status();
        result = status.at("network");
        return result.at("active_connections") == expected &&
            status.at("user_capacity").at("sessions").at("reserved") == expected;
    }, 3s, "Active connections did not reach " + std::to_string(expected));
    return result;
}

void check_connection_ceiling(const char* binary, const char* openssl, int connections, int sessions) {
    AdcHub hub(binary, openssl, "dc24h-limits", options(connections, sessions, 8));
    check_effective_limits(hub, connections, sessions, 8);
    auto first = hub.connect();
    first->handshake();
    {
        const auto waiting = hub.connect_socket(true);
        wait_for([&] { return count_text(hub.log(), "event=accepted") == 2; }, 3s, "Two connections were not accepted");
        for (const bool encrypted : {false, true}) {
            AdcPeer(hub.connect_socket(encrypted)).expect_eof();
        }
        const auto snapshot = wait_active(hub, 2);
        require(snapshot.at("accepted_connections") == 2 && snapshot.at("adcs_handshakes") == 0 &&
                snapshot.at("security_rejected") == 0, "Excess connections reached security or TLS processing");
    }
    wait_active(hub, 1);
    auto replacement = hub.connect(true);
    replacement->login("Replacement", 3);
    require(wait_active(hub, 2).at("accepted_connections") == 3, "Released session slot was not reused");
    first.reset();
    replacement.reset();
    wait_active(hub, 0);
    const auto log = hub.stop();
    require(count_text(log, connections < sessions ? "Network connection limit reached" : "User session limit reached") == 1,
            "Capacity warning was not limited");
    contains(log, "accepted=3 rejected=2");
}

void check_user_ceiling(const char* binary, const char* openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-users-limit", options(8, 6, 2));
    check_effective_limits(hub, 8, 6, 2);
    const auto watcher = hub.connect(!encrypted);
    watcher->login("Watcher", 1);
    const auto owner = hub.connect(encrypted);
    owner->login("Owner", 2);
    expect_prefix(*watcher, "BINF " + owner->sid + ' ');
    wait_active(hub, 2);
    wait_for([&] {
        const auto capacity = hub.status().at("user_capacity");
        return capacity.at("global").at("reserved") == 2 && capacity.at("global").at("available") == 0 &&
            capacity.at("roles").at("guest").at("reserved") == 2;
    }, 3s, "Mixed ADC/ADCS occupancy did not share the quota");
    for (int cycle = 0; cycle < 3; ++cycle) {
        const auto rejected = hub.connect(encrypted);
        rejected->handshake();
        rejected->send(rejected->identity("OverCapacityPrivate", adc_identity(3)));
        expect_line(*rejected, R"(ISTA 211 Hub\suser\slimit\sreached)");
        expect_quit(*rejected, rejected->sid);
        rejected->expect_eof();
        wait_active(hub, 2);
        const auto fence = "BINF " + watcher->sid + " DEFence";
        watcher->send(fence);
        expect_line(*watcher, fence);
        expect_line(*owner, fence);
    }
    owner->send("HSTA 299 Done");
    owner->expect_eof();
    expect_line(*watcher, "IQUI " + owner->sid);
    wait_active(hub, 1);
    const auto replacement = hub.connect(encrypted);
    const auto frames = replacement->login("Owner", 2);
    std::set<std::string> sids;
    for (const auto& frame : frames) {
        if (frame.starts_with("BINF ")) {
            sids.insert(frame.substr(5, 4));
        }
    }
    require(sids == std::set{watcher->sid, replacement->sid, replacement->bot_sid()} && replacement->sid != owner->sid,
            "Unexpected membership after reuse of an online user slot");
    expect_prefix(*watcher, "BINF " + replacement->sid + ' ');
    const auto log = hub.stop();
    require(count_text(log, "event=login_ready") == 3 && count_text(log, "event=login_rejected") == 3,
            "Unexpected user quota admission events");
    excludes(log, "OverCapacityPrivate");
    ConnectionEvents(log).expect_one_departure_per_connection(6);
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const auto* binary, const auto* openssl) {
        check_connection_ceiling(binary, openssl, 2, 4);
        check_connection_ceiling(binary, openssl, 4, 2);
        for (const bool encrypted : {false, true}) {
            check_user_ceiling(binary, openssl, encrypted);
        }
    });
}
