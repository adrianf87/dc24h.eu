#include "chat_process_test_support.hpp"

namespace {
using namespace chat_process_test;

void check_flags(const std::string& binary, const std::string& openssl) {
    AdcHub hub(binary, openssl, "dc24h-flags", {.api = true, .log_connections = true,
        .extra_sections = std::string("[security]\nmax_frames_per_second=10000\nmax_accepts_per_minute=256\n")
                          + high_chat_budget});
    const auto peers = login_peers(hub, "Flags", {false, true, false});
    constexpr std::pair<std::string_view, std::string_view> actions[] = {
        {"", ""}, {" ME0", " ME0"}, {" ME-0", " ME0"}, {" ME01", " ME1"}, {" ME1", " ME1"}
    };
    for (const unsigned sender : {0U, 1U}) {
        auto& source = *peers[sender];
        const auto& target = *peers[1 - sender];
        for (const std::string_view kind : {"BMSG", "DMSG", "EMSG"}) {
            const bool broadcast = kind == "BMSG";
            const auto header = std::string(kind) + ' ' + source.sid + (broadcast ? "" : " " + target.sid);
            const auto message = header + R"( FlagSecretŻółw\sPMBBBB\sME1\nBMSG\sAAAA\sinjected\\path)";
            for (const auto& [input, canonical] : actions) {
                for (const bool pm : {false, true}) {
                    if (broadcast && pm) {
                        continue;
                    }
                    const auto reply = pm ? " PM" + source.sid : "";
                    const auto expected = message + reply + std::string(canonical);
                    const auto fence = "BMSG " + source.sid + " FlagFence";
                    source.send(message + std::string(input) + " XXFlagSecretMeta" + reply + " XXfuture");
                    source.send(fence);
                    for (const auto& peer : peers) {
                        if (broadcast || peer.get() == &target || (kind == "EMSG" && peer.get() == &source)) {
                            expect_line(*peer, expected);
                        }
                        expect_line(*peer, fence);
                    }
                }
            }
        }
        for (const auto& frame : {"BMSG " + source.sid + " FlagSecretHidden ME1 PM" + source.sid,
                                  "EMSG " + source.sid + ' ' + target.sid + " FlagSecretHidden ME0 PM" + peers[2]->sid}) {
            source.send(frame);
            expect_prefix(source, "ISTA 125 ");
        }
        const auto fence = "BMSG " + source.sid + " RecoveryFence";
        source.send(fence);
        expect_all(peers, fence);
    }
    for (const bool encrypted : {false, true}) {
        for (const auto flags : {" ME0 ME0", " ME1 ME0", " ME", " ME2", " ME+1", " ME9223372036854775808",
                                 " PM", " PMabc0", " PMAAAB PMAAAB"}) {
            auto bad = hub.connect(encrypted);
            bad->login("BadFlags", 9);
            for (const auto& peer : peers) {
                expect_prefix(*peer, "BINF " + bad->sid + ' ');
            }
            bad->send("EMSG " + bad->sid + ' ' + peers[0]->sid + " FlagSecretInvalid" + flags);
            const auto terminal = bad->drain_until_closed();
            require(terminal.starts_with("ISTA 240 ") && terminal.find("IQUI " + bad->sid + ' ') != terminal.npos);
            expect_private_values_absent(terminal, {"FlagSecret"});
            expect_all(peers, "IQUI " + bad->sid);
        }
    }
    const auto fence = "BMSG " + peers[0]->sid + " FinalFence";
    peers[0]->send(fence);
    expect_all(peers, fence);
    expect_private_values_absent(hub.status().dump(), {"FlagSecret"});
    expect_private_values_absent(hub.stop(), {"FlagSecret", "injected"});
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, check_flags);
}
