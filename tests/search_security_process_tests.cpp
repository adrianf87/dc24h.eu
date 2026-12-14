#include "process_test_command.hpp"
#include "search_process_test_support.hpp"

namespace {
using namespace search_process_test;

struct SearchFixture {
    SearchFixture(const char* binary, const char* openssl, bool encrypted, const std::string& settings)
        : hub(binary, openssl, "dc24h-search-security", options(high_frame_budget + std::string("[search]\n") + settings)),
          peers(chat_process_test::login_peers(hub, "SecurityUser", {encrypted, encrypted, encrypted})) {}

    void barrier() {
        fence(*peers[1], "SecurityFence", {peers[0].get(), peers[1].get(), peers[2].get()});
    }

    AdcHub hub;
    chat_process_test::Peers peers;
};

std::string query(AdcPeer& source, AdcPeer& target, std::string_view token) {
    auto frame = "DSCH " + source.sid + ' ' + target.sid + " ANSecurityPrivate TO" + std::string(token);
    source.send(frame);
    return frame;
}

std::string result(AdcPeer& source, AdcPeer& target, std::string_view token = {}) {
    auto frame = "DRES " + source.sid + ' ' + target.sid + " FN/SecurityPrivate SI0 TR" + tth;
    if (!token.empty()) {
        frame += " TO" + std::string(token);
    }
    source.send(frame);
    return frame;
}

void rate_limits(const char* binary, const char* openssl, bool encrypted) {
    SearchFixture fixture(binary, openssl, encrypted, "query_rate=1\nquery_burst=1\nresult_rate=1\nresult_burst=1\n");
    auto& [source, responder, other] = fixture.peers;
    const auto before = fixture.hub.status().at("chat");
    constexpr auto token = "SecurityPrivateToken";
    constexpr auto refused = "SecurityRefusedToken";

    expect_line(*responder, query(*source, *responder, token));
    query(*source, *responder, refused);
    expect_line(*source, R"(ISTA 100 Search\srate\slimit\sexceeded FCDSCH)");
    for (int attempt = 0; attempt < 8; ++attempt) {
        query(*source, *responder, refused);
    }
    // A same-stream fence confirms the burst has been processed before refill.
    fence(*source, "SearchQuotaFence", {source.get(), responder.get(), other.get()});
    std::this_thread::sleep_for(1050ms);
    expect_line(*responder, query(*source, *responder, refused));
    fixture.barrier();

    expect_line(*source, result(*responder, *source, token));
    result(*other, *source, refused);
    expect_line(*other, R"(ISTA 100 Search\srecipient\srate\slimit\sexceeded FCDRES)");
    for (int attempt = 0; attempt < 5; ++attempt) {
        result(*other, *source, refused);
    }
    fence(*other, "ResultQuotaFence", {source.get(), responder.get(), other.get()});
    std::this_thread::sleep_for(1050ms);
    expect_line(*source, result(*other, *source, refused));
    fixture.barrier();
    require(fixture.hub.status().at("chat") == before, "Search traffic changed chat counters");

    auto waiting = fixture.hub.connect();
    waiting->handshake();
    waiting->send("DSCH " + waiting->sid + ' ' + source->sid + " ANbad");
    expect_closed_with(*waiting, "ISTA 244 ");
    source->send("DSCH " + other->sid + ' ' + responder->sid + " ANbad");
    expect_closed_with(*source, "ISTA 240 ");
    expect_all({responder.get(), other.get()}, "IQUI " + source->sid);
    expect_private(fixture.hub, {"SecurityPrivate", "SecurityRefused"});
}

void search_policies(const char* binary, const char* openssl, bool encrypted) {
    struct Policy {
        const char* settings;
        bool query;
        std::string_view expected;
    };
    constexpr Policy policies[]{
        {"queries_enabled=off\n", true, R"(ISTA 125 Search\soperation\sis\sdisabled FCDSCH)"},
        {"guest_queries=off\n", true, R"(ISTA 125 Search\soperation\snot\spermitted FCDSCH)"},
        {"results_enabled=off\n", false, R"(ISTA 125 Search\soperation\sis\sdisabled FCDRES)"},
        {"guest_results=off\n", false, R"(ISTA 125 Search\soperation\snot\spermitted FCDRES)"},
        {"require_result_token=on\n", false, R"(ISTA 100 Search\sresult\stoken\srequired FCDRES)"},
    };
    for (const auto& policy : policies) {
        SearchFixture fixture(binary, openssl, encrypted, policy.settings);
        auto& [source, target, observer] = fixture.peers;
        const auto send = [&] {
            if (policy.query) {
                query(*source, *target, "SecurityPolicyToken");
            } else {
                result(*source, *target);
            }
        };
        send();
        expect_line(*source, policy.expected);
        source->send("HSUP ADOPER");
        for (int attempt = 0; attempt < 4; ++attempt) {
            send();
        }
        fence(*source, "GuestPolicyFence", {source.get(), target.get(), observer.get()});
        fixture.hub.stop();
    }
}

void active_limits(const char* binary, const char* openssl, bool encrypted) {
    SearchFixture fixture(binary, openssl, encrypted, "query_rate=1000\nquery_burst=100\nmax_active_searches=1\n"
                          "max_active_per_user=1\nsearch_lifetime_seconds=1\n");
    auto& [source, target, other] = fixture.peers;
    expect_line(*target, query(*source, *target, "SecurityCap"));
    query(*source, *target, "SecurityCap2");
    expect_line(*source, R"(ISTA 100 Active\ssearch\slimit\sreached FCDSCH)");
    query(*other, *target, "SecurityCap3");
    expect_line(*other, R"(ISTA 100 Active\ssearch\slimit\sreached FCDSCH)");
    fixture.barrier();

    const auto old_sid = source->sid;
    source.reset();
    expect_all({target.get(), other.get()}, "IQUI " + old_sid);
    source = fixture.hub.connect(encrypted);
    login(*source, "SecurityUser0", 1, {target.get(), other.get()});
    expect_line(*target, query(*source, *target, "SecurityCap"));
    fixture.barrier();
    std::this_thread::sleep_for(1050ms);
    expect_line(*target, query(*source, *target, "SecurityCap2"));
    fixture.barrier();
    fixture.hub.stop();
}

void configuration_bounds(const char* binary) {
    const TestDirectory directory("dc24h-search-settings");
    const auto ini = directory.path / "hub.ini";
    const Arguments command{binary, "--config", ini.string(), "--check-config"};
    for (const std::string invalid : {"query_rate=0", "result_rate=0", "query_burst=0", "result_burst=1000001",
         "query_byte_rate=0", "result_byte_rate=16777217", "query_byte_burst=16383", "result_byte_burst=0",
         "max_active_searches=0", "max_active_per_user=65", "max_active_searches=1\nmax_active_per_user=2",
         "search_lifetime_seconds=3601", "guest_queries=maybe", "queries_enabled=2",
         "query_rate=1\nquery_rate=2", "unknown=1"}) {
        write_private_file(ini, "[search]\n" + invalid + '\n');
        capture(command).expect(2);
    }
    write_private_file(ini, "[search]\nmax_active_searches=65535\nmax_active_per_user=64\n"
                            "search_lifetime_seconds=3600\nquery_byte_burst=16384\nresult_byte_burst=16384\n");
    capture(command).expect(0);
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const char* binary, const char* openssl) {
        for (const bool encrypted : {false, true}) {
            rate_limits(binary, openssl, encrypted);
            search_policies(binary, openssl, encrypted);
            active_limits(binary, openssl, encrypted);
        }
        configuration_bounds(binary);
    });
}
