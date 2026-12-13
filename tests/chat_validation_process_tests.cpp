#include "chat_process_test_support.hpp"

namespace {
using namespace chat_process_test;
using namespace std::string_view_literals;

void validate(const std::string& binary, const std::string& openssl) {
    AdcHub hub(binary, openssl, "dc24h-validation", {.api = true, .log_connections = true,
        .extra_sections = std::string("[security]\nmax_accepts_per_minute=256\nmax_frames_per_second=10000\n") +
                          high_chat_budget});
    const auto peers = login_peers(hub, "Validation", {false, true, false});
    for (auto* source : {peers[0].get(), peers[1].get()}) {
        const auto prefix = "BMSG " + source->sid + ' ';
        for (const auto malformed : {"ValidationSecret\t"sv, "ValidationSecret\r"sv, "ValidationSecret\0"sv,
                                     "ValidationSecret\x7f"sv, "ValidationSecret\xff"sv,
                                     "ValidationSecrete\xcc\x81"sv, R"(ValidationSecret\q)"sv, ""sv}) {
            source->send(prefix + std::string(malformed));
            source->send(prefix + "RecoveryFence");
            expect_all(peers, prefix + "RecoveryFence");
        }
        source->send("DMSG AAA0 " + peers[2]->sid + " ValidationSecret");
        source->send(prefix + "SIDRecoveryFence");
        expect_all(peers, prefix + "SIDRecoveryFence");
        for (const auto text : {R"(\s\sValidationSecretŻółw\s😀\s\s)", R"(ValidationSecret\n\nBMSG\sAAAA\sinjected\\path)"}) {
            source->send(prefix + text + " ME0");
            expect_all(peers, prefix + text + " ME0");
        }
        const auto exact = prefix + std::string(16384 - prefix.size(), 'x');
        source->send(exact);
        expect_all(peers, exact);
        source->send(exact + 'x');
        source->send(prefix + "BoundFence");
        expect_all(peers, prefix + "BoundFence");
    }

    for (const bool encrypted : {false, true}) {
        for (const auto kind : {"BMSG"sv, "DMSG"sv, "EMSG"sv}) {
            const auto target = kind == "BMSG" ? "" : " " + peers[0]->sid;
            auto early = hub.connect(encrypted);
            early->handshake();
            early->send(std::string(kind) + ' ' + early->sid + target + " ValidationSecretEarly");
            const auto early_reply = early->drain_until_closed();
            require(early_reply.starts_with("ISTA 244 "), "Expected a terminal pre-login rejection");
            expect_private_values_absent(early_reply, {"ValidationSecret"});

            auto forged = hub.connect(encrypted);
            forged->login("BadValidation", 9);
            for (const auto& peer : peers) {
                expect_prefix(*peer, "BINF " + forged->sid + ' ');
            }
            forged->send(std::string(kind) + ' ' + peers[1]->sid + target + " ValidationSecretForged");
            const auto forged_reply = forged->drain_until_closed();
            require(forged_reply.starts_with("ISTA 240 "), "Expected a terminal invalid SID rejection");
            expect_private_values_absent(forged_reply, {"ValidationSecret"});
            expect_all(peers, "IQUI " + forged->sid);
        }
    }
    const auto fence = "BMSG " + peers[0]->sid + " FinalFence";
    peers[0]->send(fence);
    expect_all(peers, fence);
    expect_private_values_absent(hub.status().dump(), {"ValidationSecret"});
    expect_private_values_absent(hub.stop(), {"ValidationSecret", "injected"});
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, validate);
}
