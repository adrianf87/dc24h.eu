#include "transfer_process_test_support.hpp"

namespace {
using namespace transfer_process_test;
using Json = nlohmann::json;

void check_counters(const char* binary, const char* openssl, bool ipv6) {
    TransferPeers fixture(binary, openssl, "dc24h-transfer-stats", ipv6,
                          "[security]\nmax_frames_per_second=100000\n");
    const auto a = fixture.login("LimitsUser", 1, false, true);
    auto b = fixture.login("LimitsUser", 2, true, true);
    const auto c = fixture.login("LimitsUser", 3, false, true);
    const auto initial = fixture.hub.status();
    expect_transfer_statistics(initial, Json::object());
    const auto passive = "BINF " + b->sid + " SU";
    fixture.exchange(*b, {passive}, {{a.get(), {passive}}, {b.get(), {passive}}, {c.get(), {passive}}});
    const auto offer = "ECTM " + a->sid + ' ' + b->sid + " ADCS/1.0 01515 StatisticsPrivateToken";
    fixture.exchange(*a, {offer}, {{a.get(), {offer}}, {b.get(), {offer}}});
    const auto bad = "ECTM " + a->sid + ' ' + b->sid + " ADCS/1.0 0 StatisticsPrivateToken";
    fixture.exchange(*a, {bad}, {{a.get(), {R"(ISTA 100 Invalid\sconnection\srequest FCECTM)"}}});
    const auto missing = "ECTM " + a->sid + " ZZZZ ADCS/1.0 01515 StatisticsPrivateToken";
    fixture.exchange(*a, {missing}, {{a.get(), {R"(ISTA 140 CTM\srecipient\sunavailable FCECTM)"}}});
    const auto reverse = "DRCM " + b->sid + ' ' + a->sid + " ADC/1.0 StatisticsPrivateToken";
    fixture.exchange(*b, {reverse}, {{a.get(), {reverse}}});
    const auto incompatible = "ERCM " + a->sid + ' ' + b->sid + " ADC/1.0 StatisticsPrivateToken";
    fixture.exchange(*a, {incompatible}, {{a.get(), {R"(ISTA 100 RCM\srequires\spassive\ssender\sand\sactive\srecipient FCERCM)"}}});
    const auto details = ' ' + b->sid + ' ' + a->sid + " ";
    const std::string report_body = " StatisticsPrivateFailure PRADCS/1.0 TOStatisticsPrivateToken";
    const auto direct = "DSTA" + details + "141" + report_body;
    const auto echo = "ESTA" + details + "242" + report_body;
    fixture.exchange(*b, {direct}, {{a.get(), {direct}}});
    fixture.exchange(*b, {echo}, {{a.get(), {echo}}, {b.get(), {echo}}});
    const auto missing_report = "DSTA " + c->sid + " ZZZZ 141 Missing PRADC/1.0 TOStatisticsPrivateToken";
    fixture.exchange(*c, {missing_report}, {{c.get(), {R"(ISTA 140 Status\srecipient\sunavailable FCDSTA)"}}});

    const Json expected{{"ctm_received", 3}, {"ctm_routed", 1}, {"ctm_rejected", 2}, {"ctm_queued", 2},
        {"rcm_received", 2}, {"rcm_routed", 1}, {"rcm_rejected", 1}, {"rcm_queued", 1},
        {"peer_protocol_unsupported", 1}, {"peer_connection_failed", 1}};
    const auto snapshot = fixture.hub.status();
    expect_transfer_statistics(snapshot, expected);
    expect_chat_search_unchanged(initial, snapshot);
    expect_private_values_absent(snapshot.dump(), {"StatisticsPrivate", "LimitsUser", fixture.hub.secret,
                                                   fixture.hub.config_path().parent_path().string()});
    const auto departed = b->sid;
    fixture.remove(*b);
    b.reset();
    fixture.quit(departed);
    expect_transfer_statistics(fixture.hub.status(), expected);
    expect_private_values_absent(fixture.hub.stop(), {"StatisticsPrivate", fixture.hub.secret});
    expect_transfer_statistics(fixture.hub.status_after_restart(binary), Json::object());
}

void check_rate_denials(const char* binary, const char* openssl, bool ipv6) {
    TransferPeers fixture(binary, openssl, "dc24h-transfer-stat-limits", ipv6,
        "[security]\nmax_frames_per_second=100000\n[transfers]\n"
        "request_rate=1\nrequest_burst=1\nincoming_rate=1\nincoming_burst=1\n");
    const auto a = fixture.login("LimitsUser", 1, false, true);
    const auto b = fixture.login("LimitsUser", 2, true, true);
    const auto c = fixture.login("LimitsUser", 3, false, true);
    const auto target = ' ' + b->sid + " ADC/1.0 1515 PrivateStatsLimit";
    const auto offer = "DCTM " + a->sid + target;
    fixture.exchange(*a, std::vector<std::string>(4, offer),
        {{b.get(), {offer}}, {a.get(), {R"(ISTA 100 Connection\srequest\srate\slimit\sexceeded FCDCTM)"}}});
    fixture.exchange(*c, {"ECTM " + c->sid + target},
        {{c.get(), {R"(ISTA 100 Connection\srequest\srate\slimit\sexceeded FCECTM)"}}});
    expect_transfer_statistics(fixture.hub.status(), {{"ctm_received", 5}, {"ctm_routed", 1}, {"ctm_rate_limited", 3},
                                                      {"ctm_recipient_limited", 1}, {"ctm_queued", 1}});
    fixture.hub.stop();
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const auto* binary, const auto* openssl) {
        for (const bool ipv6 : {false, true}) {
            check_counters(binary, openssl, ipv6);
            check_rate_denials(binary, openssl, ipv6);
        }
    });
}
