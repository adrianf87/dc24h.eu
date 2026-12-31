#include "process_test_command.hpp"
#include "search_process_test_support.hpp"

#include <exception>
#include <iostream>

namespace {
using namespace search_process_test;
using Json = nlohmann::json;

Json zero_counters() {
    Json counters = Json::object();
    for (const auto* key : {
        "queries_received", "queries_routed", "queries_rejected", "queries_rate_limited", "queries_ignored",
        "query_errors", "query_queued", "query_unavailable", "query_refused", "query_canceled",
        "results_received", "results_routed", "results_rejected", "results_rate_limited", "results_recipient_limited",
        "result_errors", "result_queued", "result_unavailable", "result_refused", "tracked_searches"}) {
        counters[key] = 0;
    }
    return counters;
}

void search_configuration_diagnostics(const char* binary) {
    const TestDirectory directory("dc24h-search-config-diagnostics");
    const auto ini = directory.path / "hub.ini";
    write_private_file(ini, "[network]\nlisten=127.0.0.1:0\n[search]\nquery_byte_burst=16383\n");
    const auto flood = capture({binary, "--config", ini.string(), "--check-config", "--language", "us"});
    flood.expect(2);
    contains(flood.err, "Invalid search anti-flood limits");
    excludes(flood.err, "Unexpected process error");
    write_private_file(ini, "[network]\nlisten=127.0.0.1:0\n[search]\nmax_active_searches=1\nmax_active_per_user=2\n");
    const auto tokens = capture({binary, "--config", ini.string(), "--check-config", "--language", "pl"});
    tokens.expect(2);
    contains(tokens.err, "Niepoprawne limity okien tokenów wyszukiwania");
    excludes(tokens.err, "Unexpected process error");
    excludes(tokens.err, "Nieoczekiwany błąd procesu");
}

void search_statistics(const char* binary, const char* openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-search-stats", options(
        "[search]\nquery_rate=100\nquery_burst=50\nmax_active_searches=2\n"
        "max_active_per_user=1\nsearch_lifetime_seconds=3\nrequire_result_token=on\n"));
    const Json configuration = {
        {"queries_enabled", true}, {"results_enabled", true}, {"guest_queries", true}, {"guest_results", true},
        {"require_result_token", true}, {"max_active_searches", 2}, {"max_active_per_user", 1},
        {"search_lifetime_seconds", 3}, {"query_rate", 100}, {"query_burst", 50}, {"query_byte_rate", 32768},
        {"query_byte_burst", 131072}, {"result_rate", 64}, {"result_burst", 128}, {"result_byte_rate", 262144},
        {"result_byte_burst", 1048576}};
    const auto zero = zero_counters();
    const auto initial = hub.status().at("search");
    require(initial.at("statistics") == zero, "Unexpected initial search counters");
    require(initial.at("configuration") == configuration, "Unexpected effective search settings");

    auto source = hub.connect(encrypted);
    login(*source, "StatsSource", 1, {});
    auto target = hub.connect();
    login(*target, "StatsTarget", 2, {source.get()});
    const auto chat_before = hub.status().at("chat");
    const auto query = "DSCH " + source->sid + ' ' + target->sid + " ANStatsPrivate TOStatsPrivateToken";
    source->send(query);
    expect_line(*target, query);
    const auto result = "DRES " + target->sid + ' ' + source->sid + " FN/StatsPrivate SI0 TR" +
                        tth + " TOStatsPrivateToken";
    target->send(result);
    expect_line(*source, result);
    source->send(query);
    expect_prefix(*source, R"(ISTA 100 Search\stoken)");
    source->send("BSCH " + source->sid + " TOignored");
    fence(*source, "StatsFence", {source.get(), target.get()});
    target->send("DRES " + target->sid + ' ' + source->sid + " FNbad SI-1 TOStatsPrivateToken");
    expect_line(*target, R"(ISTA 100 Invalid\ssearch\sresult FCDRES)");

    auto expected = zero;
    expected.update(Json{{"queries_received", 3}, {"queries_routed", 1}, {"queries_rejected", 1},
                          {"queries_ignored", 1}, {"query_queued", 1}, {"results_received", 2},
                          {"results_routed", 1}, {"results_rejected", 1}, {"result_queued", 1},
                          {"tracked_searches", 1}});
    Json snapshot;
    wait_for([&] {
        snapshot = hub.status();
        return snapshot.at("search").at("statistics") == expected;
    }, 3s, "Unexpected search counters after processing search traffic");
    require(snapshot.at("search").at("configuration") == configuration, "Search settings changed");
    require(snapshot.at("chat") == chat_before, "Search traffic changed chat counters");
    const auto sample_uptime = snapshot.at("observation_uptime_ms").get<std::uint64_t>();
    require(sample_uptime / 1000 <= snapshot.at("server").at("uptime_seconds").get<std::uint64_t>(),
            "Search snapshot was sampled after its status response");
    expect_private_values_absent(snapshot.dump(),
        {"StatsPrivate", "StatsSource", "StatsTarget", hub.secret, hub.config_path().string()});

    expected["tracked_searches"] = 0;
    wait_for([&] {
        snapshot = hub.status();
        return snapshot.at("search").at("statistics") == expected;
    },
             5s, "Idle hub did not expire the tracked search");
    require(snapshot.at("observation_uptime_ms").get<std::uint64_t>() > sample_uptime,
            "Token expiry did not advance the reactor observation time");
    source->send(query);
    expect_line(*target, query);
    expected.update(Json{{"queries_received", 4}, {"queries_routed", 2}, {"query_queued", 2}, {"tracked_searches", 1}});
    wait_for([&] { return hub.status().at("search").at("statistics") == expected; },
             2s, "Expired token could not be reused");

    const auto old_sid = source->sid;
    source.reset();
    expect_line(*target, "IQUI " + old_sid);
    expected["tracked_searches"] = 0;
    wait_for([&] { return hub.status().at("search").at("statistics") == expected; },
             3s, "Disconnect did not clear the tracked search");
    expect_private_values_absent(hub.stop(), {"StatsPrivate", hub.secret});

    const auto fresh = hub.status_after_restart(binary).at("search");
    require(fresh.at("statistics") == zero, "Search counters persisted across restart");
    require(fresh.at("configuration") == configuration, "Restart changed search settings");
}
} // namespace

int main(int argc, char** argv) {
    if (argc < 2) { return 2; }
    try { search_configuration_diagnostics(argv[1]); }
    catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
    return search_process_test::run(argc, argv, search_statistics);
}
