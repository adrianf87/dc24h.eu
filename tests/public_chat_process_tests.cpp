#include "chat_process_test_support.hpp"

namespace {
using namespace chat_process_test;

void ordered_public_chat(const char* binary, const char* openssl) {
    AdcHub hub(binary, openssl, "dc24h-public", {
        .log_connections = true,
        .extra_sections = high_chat_budget,
    });
    const auto peers = login_peers(hub, "Public", {false, true, false});

    const auto away = "BINF " + peers[2]->sid + " AW2";
    peers[2]->send(away);
    expect_all(peers, away);
    for (const std::size_t owner : {0, 1}) {
        auto& sender = *peers[owner];
        std::vector<std::string> expected;
        for (int index = 0; index < 20; ++index) {
            const auto body = "BMSG " + sender.sid + " PublicBurst" + std::to_string(index) +
                              R"(\sŻółw\s😀\nline\\path)";
            if (index == 10) {
                const auto update = "BINF " + sender.sid + " DEOrdered";
                sender.send(update);
                expected.push_back(update);
            }
            sender.send(body + " ME01 XXPrivateExtension PDPrivatePayload");
            expected.push_back(body + " ME1");
        }
        for (const auto& peer : peers) {
            for (const auto& wire : expected) {
                expect_line(*peer, wire);
            }
        }
    }

    const auto exact = "BMSG " + peers[0]->sid + ' ' + std::string(16384 - 10, 'x');
    peers[0]->send(exact);
    expect_all(peers, exact);
    peers[1]->send("BMSG " + peers[1]->sid + ' ' + std::string(16384 - 9, 'x'));
    const auto after_oversize = "BMSG " + peers[1]->sid + " AfterOversize";
    peers[1]->send(after_oversize);
    expect_all(peers, after_oversize);

    for (const std::size_t owner : {0, 1}) {
        auto& sender = *peers[owner];
        sender.send("BMSG " + sender.sid + " PrivateIntent PM" + sender.sid);
        expect_prefix(sender, "ISTA 125 ");
        sender.send("BMSG " + sender.sid + R"( !help\sPrivateIntentCommand PM)" + sender.sid);
        expect_prefix(sender, "ISTA 125 ");
        const auto fence = "BMSG " + sender.sid + " PublicFence";
        sender.send(fence);
        expect_all(peers, fence);
    }
    const auto whitespace = "BMSG " + peers[2]->sid + R"( \s\s ME0)";
    peers[2]->send(whitespace);
    expect_all(peers, whitespace);
    expect_private_values_absent(hub.stop(), {"PublicBurst", "PrivateExtension", "PrivatePayload", "PrivateIntent"});
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, ordered_public_chat);
}
