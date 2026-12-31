#include "adc_process_test_hub.hpp"
#include "process_test_command.hpp"

#include <array>
#include <future>
#include <iostream>
#include <regex>

namespace {
using namespace process_test;
using Json = nlohmann::json;

void check_gauges(const Json& snapshot) {
    const auto& network = snapshot.at("network");
    const auto& users = snapshot.at("users");
    const auto& monitoring = snapshot.at("monitoring");
    const auto accepted = network.at("accepted_connections").get<std::uint64_t>();
    const auto active = network.at("active_connections").get<std::uint64_t>();
    const auto closed = network.at("closed_connections").get<std::uint64_t>();
    const auto online = users.at("online").get<std::uint64_t>();
    require(active <= network.at("peak_connections").get<std::uint64_t>() && accepted == active + closed,
            "Transport gauges and totals disagree");
    require(online <= users.at("peak_online").get<std::uint64_t>() &&
            online <= users.at("successful_logins").get<std::uint64_t>(),
            "Online user gauge exceeded its historical counters");
    require(monitoring.at("sessions_ready") == std::to_string(online) &&
            monitoring.at("sessions_created") == std::to_string(accepted) &&
            monitoring.at("sessions_completed") == std::to_string(closed),
            "Session counters disagree with the transport and user counters");
    require(snapshot.at("user_capacity").at("sessions").at("reserved") == active,
            "Session capacity disagrees with active connections");
}

Json wait_counters(const AdcHub& hub, const Json& expected) {
    Json snapshot;
    const auto deadline = std::chrono::steady_clock::now() + 4s;
    for (;;) {
        snapshot = hub.status();
        check_gauges(snapshot);
        auto counters = snapshot.at("network");
        counters.update(snapshot.at("users"));
        bool matches = true;
        for (const auto& [key, count] : expected.items()) {
            matches = matches && counters.at(key) == count;
        }
        if (matches) {
            return snapshot;
        }
        require(std::chrono::steady_clock::now() < deadline, "Unexpected counters: " + counters.dump());
        std::this_thread::sleep_for(10ms);
    }
}

void bytes(const char* binary, const char* openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-stat-bytes", {.api = true});
    auto peer = hub.connect(encrypted);
    wait_counters(hub, {{"active_connections", 1}, {"online", 0}, {"received_bytes", 0},
                        {"sent_bytes", 0}, {"adcs_handshakes", encrypted ? 1 : 0}});
    constexpr std::string_view wire = "HSUP ADBASE ADTIGR\n";
    peer->write_fragmented(wire, 1);
    const auto sup = peer->line();
    const auto sid = peer->line();
    const auto received = sup.size() + sid.size() + 2;
    wait_counters(hub, {{"received_bytes", wire.size()}, {"sent_bytes", received},
                        {"successful_logins", 0}, {"online", 0}});
    peer->write("\n");
    wait_counters(hub, {{"received_bytes", wire.size() + 1}, {"sent_bytes", received},
                        {"successful_logins", 0}, {"adc_frames", 1}});
    peer.reset();
    wait_counters(hub, {{"active_connections", 0}, {"closed_connections", 1}});
    hub.stop();
}

void mixed_lifetimes(const char* binary, const char* openssl) {
    AdcHub hub(binary, openssl, "dc24h-stats", {.api = true, .log_connections = true,
        .network_settings = "max_connections=3\n",
        .extra_sections = "[security]\nmax_connections_per_ip=8\nmax_pending_logins=8\n"});
    const auto initial = wait_counters(hub, {{"active_connections", 0}, {"accepted_connections", 0},
        {"closed_connections", 0}, {"rejected_connections", 0}, {"online", 0}, {"peak_online", 0},
        {"successful_logins", 0}, {"sent_bytes", 0}});
    auto first = hub.connect();
    first->login("PrivateŻółw", 1);
    wait_counters(hub, {{"online", 1}, {"successful_logins", 1}});
    auto second = hub.connect(true);
    second->login("PrivateOther", 2);
    expect_prefix(*first, "BINF " + second->sid);
    wait_counters(hub, {{"active_connections", 2}, {"online", 2}, {"peak_online", 2}, {"successful_logins", 2}});

    {
        const auto waiting = hub.connect_socket(true);
        wait_counters(hub, {{"active_connections", 3}, {"accepted_connections", 3}, {"online", 2}, {"peak_connections", 3}});
        for (const bool encrypted : {false, true}) {
            AdcPeer excess(hub.connect_socket(encrypted));
            excess.expect_eof();
        }
        wait_counters(hub, {{"rejected_connections", 2}, {"online", 2}, {"closed_connections", 0}});
    }
    wait_counters(hub, {{"active_connections", 2}, {"closed_connections", 1}});

    auto bad = hub.connect(true);
    bad->handshake();
    auto invalid = adc_identity(3);
    invalid.cid = adc_identity(4).cid;
    bad->send(bad->identity("NeverOnlinePrivate", invalid));
    expect_prefix(*bad, "ISTA 227 ");
    expect_prefix(*bad, "IQUI " + bad->sid);
    bad->expect_eof();
    wait_counters(hub, {{"active_connections", 2}, {"accepted_connections", 4}, {"closed_connections", 2},
                        {"online", 2}, {"successful_logins", 2}, {"rejected_connections", 2}});

    first->send("BINF " + first->sid + " NIRenamedPrivate DEUpdated");
    const auto update = first->line();
    expect_line(*second, update);
    std::array<std::future<void>, 4> readers;
    const auto identity = adc_identity(1);
    for (auto& reader : readers) {
        reader = std::async(std::launch::async, [&] {
            for (int attempt = 0; attempt < 3; ++attempt) {
                const auto snapshot = hub.status();
                check_gauges(snapshot);
                require(snapshot.at("users") == Json{{"online", 2}, {"peak_online", 2}, {"successful_logins", 2}},
                        "Unexpected counters in concurrent snapshot");
                expect_private_values_absent(snapshot.dump(), {"Private", hub.secret, identity.pid, identity.cid});
            }
        });
    }
    for (auto& reader : readers) {
        reader.get();
    }

    const auto old_sid = first->sid;
    first.reset();
    expect_line(*second, "IQUI " + old_sid);
    wait_counters(hub, {{"active_connections", 1}, {"closed_connections", 3}, {"online", 1}});
    const auto replacement = hub.connect();
    replacement->login("RenamedPrivate", 1);
    expect_prefix(*second, "BINF " + replacement->sid);
    wait_counters(hub, {{"online", 2}, {"successful_logins", 3}, {"peak_online", 2}});
    replacement->send("HSTA 299 Done");
    replacement->expect_eof();
    expect_line(*second, "IQUI " + replacement->sid);
    second.reset();
    const auto final = wait_counters(hub, {{"active_connections", 0}, {"accepted_connections", 5},
        {"closed_connections", 5}, {"online", 0}, {"peak_online", 2}, {"successful_logins", 3},
        {"rejected_connections", 2}});
    require(final["network"]["received_bytes"] > initial["network"]["received_bytes"] &&
            final["network"]["sent_bytes"].get<unsigned long long>() > 0, "Application byte counters did not advance");
    const auto log = hub.stop();
    contains(log, "Users stopped; online=0 peak_online=2 successful_logins=3");
    require(std::regex_search(log, std::regex("sent_bytes=[0-9]+ closed=5 peak_connections=3")),
            "Missing network counter shutdown summary");
    excludes(log, "NeverOnlinePrivate");
}
} // namespace

int main(int argc, char** argv) try {
    require(argc == 3, "Expected hub and OpenSSL executables");
    ::signal(SIGPIPE, SIG_IGN);
    bytes(argv[1], argv[2], false);
    bytes(argv[1], argv[2], true);
    mixed_lifetimes(argv[1], argv[2]);
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
