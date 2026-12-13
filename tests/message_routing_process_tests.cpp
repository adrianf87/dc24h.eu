#include "chat_process_test_support.hpp"

namespace {
using namespace chat_process_test;

void check_routing(const std::string& binary, const std::string& openssl) {
    AdcHub hub(binary, openssl, "dc24h-routing", {.api = true, .log_connections = true,
        .extra_sections = std::string("[security]\nmax_frames_per_second=10000\n") + high_chat_budget});
    std::array<std::unique_ptr<AdcPeer>, 4> peers;
    for (unsigned index = 0; index < peers.size(); ++index) {
        auto& peer = peers[index];
        peer = hub.connect(index % 2 == 1);
        peer->login("Route" + std::to_string(index), index + 1);
        for (unsigned earlier = 0; earlier < index; ++earlier) {
            expect_prefix(*peers[earlier], "BINF " + peer->sid + ' ');
        }
    }
    auto pending = hub.connect(true);
    pending->handshake();
    for (const unsigned sender_index : {0U, 1U}) {
        auto& sender = *peers[sender_index];
        std::array<std::vector<std::string>, 4> expected;
        std::string wire;
        constexpr std::array commands{"BMSG", "DMSG", "EMSG"};
        for (unsigned index = 0; index < 36; ++index) {
            const std::string_view kind = commands[index % commands.size()];
            const auto target_index = (index / 3) % peers.size();
            const auto& target = *peers[target_index];
            const bool broadcast = kind == "BMSG";
            auto frame = std::string(kind) + ' ' + sender.sid + (broadcast ? "" : " " + target.sid);
            frame += " RouteSecret" + std::to_string(index) + R"(Żółw\s\nBMSG\sAAAA\sinjected\\path)";
            if (!broadcast) {
                frame += " PM" + sender.sid;
            }
            frame += " ME1";
            wire += frame + " XXRouteSecretMetadata PDRouteSecretCredential\n";
            for (unsigned recipient = 0; recipient < peers.size(); ++recipient) {
                if (broadcast || recipient == target_index || (kind == "EMSG" && recipient == sender_index)) {
                    expected[recipient].push_back(frame);
                }
            }
        }
        const auto fence = "BMSG " + sender.sid + " RoutingFence";
        sender.write(wire + fence + '\n');
        for (unsigned index = 0; index < peers.size(); ++index) {
            for (const auto& frame : expected[index]) {
                expect_line(*peers[index], frame);
            }
            expect_line(*peers[index], fence);
        }
    }
    auto& [source, target, observer, fourth] = peers;
    for (const auto& frame : {"BMSG " + source->sid + " RouteSecretHidden PM" + source->sid,
                              "FMSG " + source->sid + " +TCP4 RouteSecretHidden",
                              std::string("HMSG RouteSecretHidden"),
                              "EMSG " + source->sid + ' ' + target->sid + " RouteSecretHidden PM" + observer->sid}) {
        source->send(frame);
        expect_prefix(*source, "ISTA 125 ");
    }
    source->send("EMSG " + source->sid + ' ' + pending->sid + " RouteSecretHidden PM" + source->sid);
    expect_prefix(*source, "ISTA 140 ");
    pending->send(pending->identity("LateRoute", adc_identity(5)));
    pending->read_roster();
    pending->read_welcome("LateRoute");
    for (const auto& peer : peers) {
        expect_prefix(*peer, "BINF " + pending->sid + ' ');
    }
    const auto recovery = "BMSG " + source->sid + " RecoveryFence";
    source->send(recovery);
    for (const auto& peer : peers) {
        expect_line(*peer, recovery);
    }
    expect_line(*pending, recovery);

    const auto old_sid = target->sid;
    target.reset();
    const std::array survivors{source.get(), observer.get(), fourth.get(), pending.get()};
    for (auto* peer : survivors) {
        expect_line(*peer, "IQUI " + old_sid);
    }
    auto replacement = hub.connect(true);
    replacement->login("Route1", 2);
    for (auto* peer : survivors) {
        expect_prefix(*peer, "BINF " + replacement->sid + ' ');
    }
    source->send("EMSG " + source->sid + ' ' + old_sid + " RouteSecretOld PM" + source->sid);
    expect_prefix(*source, "ISTA 140 ");
    replacement->send("EMSG " + source->sid + ' ' + observer->sid + " RouteSecretForged PM" + source->sid);
    const auto terminal = replacement->drain_until_closed();
    require(terminal.starts_with("ISTA 240 "));
    expect_private_values_absent(terminal, {"RouteSecret"});
    for (auto* peer : survivors) {
        expect_line(*peer, "IQUI " + replacement->sid);
    }
    const auto final = "BMSG " + source->sid + " FinalFence";
    source->send(final);
    for (auto* peer : survivors) {
        expect_line(*peer, final);
    }
    expect_private_values_absent(hub.status().dump(), {"RouteSecret"});
    expect_private_values_absent(hub.stop(), {"RouteSecret", "injected"});
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, check_routing);
}
