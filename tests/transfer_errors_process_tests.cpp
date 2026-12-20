#include "transfer_process_test_support.hpp"

namespace {
using namespace transfer_process_test;

void check_errors(const char* binary, const char* openssl, bool ipv6) {
    TransferPeers fixture(binary, openssl, "dc24h-transfer-errors", ipv6);
    auto active = fixture.login("ErrorUser", 1, false);
    const auto passive = fixture.login("ErrorUser", 2, true);
    const auto bystander = fixture.login("ErrorUser", 3, false);
    fixture.broadcast(*active, "BINF " + active->sid + " SUTCP" + fixture.family);
    const auto before = fixture.hub.status();
    const std::string token = R"(TransferErrorPrivate\sŻółw\\token)";
    for (const char scope : {'D', 'E'}) {
        const auto offer = scope + std::string("CTM ") + active->sid + ' ' + passive->sid + " ADCS/1.0 01515 " + token;
        Audience recipients{{passive.get(), {offer}}};
        if (scope == 'E') {
            recipients[active.get()] = {offer};
        }
        fixture.exchange(*active, {offer}, recipients);
        for (const std::string code : {"141", "142", "241", "242", "199", "299"}) {
            const auto failure_token = code.ends_with("41") || code.ends_with("42") ? token : "TransferErrorPrivate";
            const auto failure = scope + std::string("STA ") + passive->sid + ' ' + active->sid + ' ' + code +
                R"( Peer\sconnection\sfailed PRADCS/1.0 TO)" + failure_token;
            Audience receivers{{active.get(), {failure}}};
            if (scope == 'E') {
                receivers[passive.get()] = {failure};
            }
            fixture.exchange(*passive, {failure + " XXErrorPrivateUnknown PDdiscard"}, receivers);
        }
    }
    for (const char scope : {'D', 'E'}) {
        const auto reverse = scope + std::string("RCM ") + passive->sid + ' ' + active->sid + " ADC/1.0 " + token;
        Audience receivers{{active.get(), {reverse}}};
        if (scope == 'E') {
            receivers[passive.get()] = {reverse};
        }
        fixture.exchange(*passive, {reverse}, receivers);
        const auto reply = "DCTM " + active->sid + ' ' + passive->sid + " ADC/1.0 1515 " + token;
        fixture.exchange(*active, {reply}, {{passive.get(), {reply}}});
    }
    for (const std::string code : {"000", "199"}) {
        fixture.exchange(*passive, {"HSTA " + code + " HubPrivateStatus"}, {});
    }
    const auto departed = passive->sid;
    passive->send("HSTA 299 PrivateFatalHubReason");
    passive->expect_eof();
    fixture.remove(*passive);
    fixture.quit(departed);
    const auto missing = "ESTA " + active->sid + ' ' + departed + " 142 Failed TO" + token;
    fixture.exchange(*active, {missing}, {{active.get(), {R"(ISTA 140 Status\srecipient\sunavailable FCESTA)"}}});
    const auto replacement = fixture.login("ErrorUser", 2, true);
    require(replacement->sid != departed, "Transfer failure replacement reused a closed SID");
    const auto fresh = "ESTA " + active->sid + ' ' + replacement->sid + " 142 Failed TO" + token;
    fixture.exchange(*active, {fresh}, {{replacement.get(), {fresh}}, {active.get(), {fresh}}});
    replacement->send("DSTA " + replacement->sid + ' ' + active->sid + " 142 Malformed TOTokenA TOTokenB");
    require(replacement->drain_until_closed().starts_with("ISTA 240 "), "Duplicate status token was accepted");
    fixture.remove(*replacement);
    fixture.quit(replacement->sid);
    const auto reset_sid = active->sid;
    active->reset_on_close();
    fixture.remove(*active);
    active.reset();
    fixture.quit(reset_sid);
    const auto after = fixture.hub.status();
    expect_chat_search_unchanged(before, after);
    require(after.at("users").at("online") == 1, "Reset left a stale online user");
    const auto private_values = {"TransferErrorPrivate", "ErrorPrivateUnknown", "PrivateFatalHubReason"};
    for (const auto* secret : private_values) {
        excludes(after.dump(), secret);
    }
    excludes(after.dump(), fixture.hub.secret);
    fixture.broadcast(*bystander, "BMSG " + bystander->sid + " ErrorHandlingRecovery");
    const auto log = fixture.hub.stop();
    require(count_text(log, "event=peer_status") == 1, "Peer status generated multiple departures");
    for (const auto* secret : private_values) {
        excludes(log, secret);
    }
    excludes(log, fixture.hub.secret);
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const auto* binary, const auto* openssl) {
        for (const bool ipv6 : {false, true}) {
            check_errors(binary, openssl, ipv6);
        }
    });
}
