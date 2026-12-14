#include "transfer_process_test_support.hpp"

namespace {
using namespace transfer_process_test;

std::string escaped(std::string_view input) {
    std::string result;
    for (const auto character : input) {
        switch (character) {
        case '\\': result += R"(\\)"; break;
        case ' ': result += R"(\s)"; break;
        case '\n': result += R"(\n)"; break;
        default: result += character;
        }
    }
    return result;
}

void check_tokens(const char* binary, const char* openssl, bool ipv6) {
    TransferPeers fixture(binary, openssl, "dc24h-transfer-tokens", ipv6);
    const auto active_a = fixture.login("TokenUser", 1, false);
    auto passive_b = fixture.login("TokenUser", 2, true);
    const auto passive_c = fixture.login("TokenUser", 3, false);
    const auto active_d = fixture.login("TokenUser", 4, true);
    const auto bystander = fixture.login("TokenUser", 5, false);
    for (auto* active : {active_a.get(), active_d.get()}) {
        fixture.broadcast(*active, "BINF " + active->sid + " SUTCP" + fixture.family);
    }
    const auto before = fixture.hub.status();
    const Arguments tokens{"A", " ", "  TokenPrivate  ", R"(TokenPrivate Żółw \😀)", "TOpositional",
        std::string(128, '0'), std::string(128, ' '), std::string(128, '\\'), std::string(124, 'T') + "😀"};
    for (const auto& token : tokens) {
        const auto encoded = escaped(token);
        for (const char scope : {'D', 'E'}) {
            const auto offer = scope + std::string("CTM ") + active_a->sid + ' ' + passive_b->sid +
                " ADCS/1.0 01515 " + encoded + " TOextension";
            const auto reverse = scope + std::string("RCM ") + passive_c->sid + ' ' + active_d->sid +
                " ADC/1.0 " + encoded + " TOextension";
            Audience expected{{passive_b.get(), {offer}}, {active_d.get(), {reverse}}};
            Audience retry{{passive_b.get(), {offer}}};
            if (scope == 'E') {
                expected[active_a.get()] = {offer};
                expected[passive_c.get()] = {reverse};
                retry[active_a.get()] = {offer};
            }
            fixture.wave({{active_a.get(), offer}, {passive_c.get(), reverse}}, expected);
            const auto reply = "DCTM " + active_d->sid + ' ' + passive_c->sid + " ADC/1.0 01516 " + encoded;
            const auto failure = "DSTA " + passive_b->sid + ' ' + active_a->sid + R"( 142 Peer\sfailed PRADCS/1.0 TO)" + encoded;
            fixture.wave({{active_d.get(), reply}, {passive_b.get(), failure + " XXTokenPrivateUnknown"}},
                         {{passive_c.get(), {reply}}, {active_a.get(), {failure}}});
            fixture.wave({{active_a.get(), offer}}, retry);
        }
    }
    const Arguments invalid{std::string(129, 'T'), std::string(125, 'T') + "😀", "bad\nTokenPrivate", "bad\u200bTokenPrivate"};
    for (const auto& token : invalid) {
        for (const bool reverse : {false, true}) {
            auto* origin = reverse ? passive_c.get() : active_a.get();
            const auto* target = reverse ? active_d.get() : passive_b.get();
            const std::string command = reverse ? "ERCM" : "ECTM";
            const auto frame = command + ' ' + origin->sid + ' ' + target->sid + " ADC/1.0 " +
                (reverse ? "" : "1515 ") + escaped(token);
            fixture.wave({{origin, frame}}, {{origin, {R"(ISTA 100 Invalid\sconnection\srequest FC)" + command}}});
        }
    }
    const auto departed = passive_b->sid;
    fixture.remove(*passive_b);
    passive_b.reset();
    fixture.quit(departed);
    const auto replacement = fixture.login("TokenUser", 6, true);
    const auto request = [&](const std::string& sid) {
        return "DCTM " + active_a->sid + ' ' + sid + " ADC/1.0 1515 TokenPrivate";
    };
    fixture.wave({{active_a.get(), request(departed)}},
                 {{active_a.get(), {R"(ISTA 140 CTM\srecipient\sunavailable FCDCTM)"}}});
    const auto fresh = request(replacement->sid);
    fixture.wave({{active_a.get(), fresh}}, {{replacement.get(), {fresh}}});
    const auto after = fixture.hub.status();
    expect_chat_search_unchanged(before, after);
    expect_transfer_statistics(after, {{"ctm_received", 60}, {"ctm_routed", 55}, {"ctm_rejected", 5}, {"ctm_queued", 73},
        {"rcm_received", 22}, {"rcm_routed", 18}, {"rcm_rejected", 4}, {"rcm_queued", 27}, {"peer_connection_failed", 18}});
    excludes(after.dump(), "TokenPrivate");
    replacement->send("DSTA " + replacement->sid + ' ' + active_a->sid + " 142 Failed PRADC/1.0 TOTokenPrivate TOother");
    require(replacement->drain_until_closed().starts_with("ISTA 2"), "Ambiguous peer failure token was accepted");
    fixture.remove(*replacement);
    fixture.quit(replacement->sid);
    fixture.broadcast(*bystander, "BMSG " + bystander->sid + " TokenRecovery");
    expect_private_values_absent(fixture.hub.stop(), {"TokenPrivate", "TOpositional", fixture.hub.secret});
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const auto* binary, const auto* openssl) {
        for (const bool ipv6 : {false, true}) {
            check_tokens(binary, openssl, ipv6);
        }
    });
}
