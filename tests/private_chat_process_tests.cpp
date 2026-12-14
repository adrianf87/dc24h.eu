#include "chat_process_test_support.hpp"
#include "process_test_command.hpp"

namespace {
using namespace chat_process_test;

void private_chat(const char* binary, const char* openssl) {
    AdcHub hub(binary, openssl, "dc24h-private", {
        .api = true,
        .log_connections = true,
        .extra_sections = high_chat_budget,
    });
    auto peers = login_peers(hub, "Private", {false, true, false});
    auto& first = *peers[0];
    auto& second = *peers[1];
    auto& observer = *peers[2];
    auto pending = hub.connect(true);
    pending->handshake();

    const auto fence = [&](AdcPeer& sender, const char* label) {
        const auto wire = "BMSG " + sender.sid + ' ' + label;
        sender.send(wire);
        expect_all(peers, wire);
    };
    for (const std::size_t index : {0, 1}) {
        auto& sender = *peers[index];
        auto& target = *peers[1 - index];
        const auto body = sender.sid + ' ' + target.sid + R"( SecretŻółw\s😀\nline\\path PM)" + sender.sid;
        const auto direct = "DMSG " + body;
        sender.send(direct + " XXPrivateUnknown PDPrivatePayload");
        expect_line(target, direct);
        fence(sender, "DirectFence");

        const auto echo = "EMSG " + body + " ME1";
        sender.send(echo);
        expect_line(target, echo);
        expect_line(sender, echo);
        for (const std::string kind : {"DMSG", "EMSG"}) {
            const auto self = kind + ' ' + sender.sid + ' ' + sender.sid + " SecretSelf PM" + sender.sid;
            sender.send(self);
            expect_line(sender, self);
        }
        fence(sender, "SelfFence");
    }
    for (const std::string& target : {std::string("ZZZZ"), pending->sid}) {
        for (const std::string kind : {"DMSG", "EMSG"}) {
            first.send(kind + ' ' + first.sid + ' ' + target + " SecretUnavailable PM" + first.sid);
            const auto reply = first.line();
            require(reply.starts_with("ISTA 140 "), "Expected unavailable private recipient");
            contains(reply, " FC" + kind);
        }
    }
    first.send("EMSG " + first.sid + ' ' + second.sid + " SecretGroup PM" + observer.sid);
    expect_prefix(first, "ISTA 125 ");

    const auto unflagged = "DMSG " + second.sid + ' ' + first.sid + " SecretUnflagged ME0";
    second.send(unflagged);
    expect_line(first, unflagged);
    fence(first, "PrivacyFence");

    pending->send(pending->identity("Later", adc_identity(4)));
    expect_prefix(*pending, "IINF ");
    for (;;) {
        const auto frame = pending->line();
        require(frame.starts_with("BINF "), "Private backlog leaked into welcome");
        if (frame.starts_with("BINF " + pending->sid + ' ')) {
            break;
        }
    }
    pending->read_welcome("Later");
    for (const auto& peer : peers) {
        expect_prefix(*peer, "BINF " + pending->sid);
    }

    const auto old_sid = second.sid;
    const auto exact = "DMSG " + first.sid + ' ' + old_sid + ' ' +
                       std::string(16384 - 15 - 7, 'x') + " PM" + first.sid;
    first.send(exact);
    expect_line(second, exact);
    peers[1].reset();
    for (auto* peer : {&first, &observer, pending.get()}) {
        expect_line(*peer, "IQUI " + old_sid);
    }
    first.send("EMSG " + first.sid + ' ' + old_sid + " SecretOld PM" + first.sid);
    expect_prefix(first, "ISTA 140 ");

    auto replacement = hub.connect(true);
    replacement->login("Private1", 2);
    for (auto* peer : {&first, &observer, pending.get()}) {
        expect_prefix(*peer, "BINF " + replacement->sid);
    }
    require(replacement->sid != old_sid, "Reconnect retained the original session");
    first.send("DMSG " + first.sid + ' ' + old_sid + " SecretStale PM" + first.sid);
    expect_prefix(first, "ISTA 140 ");
    const auto current = "EMSG " + first.sid + ' ' + replacement->sid + " SecretCurrent PM" + first.sid;
    first.send(current);
    expect_line(*replacement, current);
    expect_line(first, current);

    replacement->send("DMSG " + first.sid + ' ' + observer.sid + " SecretSpoof PM" + first.sid);
    expect_prefix(*replacement, "ISTA 240 ");
    expect_prefix(*replacement, "IQUI " + replacement->sid);
    require(replacement->drain_until_closed().empty(), "Unexpected data after terminal quit");
    for (auto* peer : {&first, &observer, pending.get()}) {
        expect_line(*peer, "IQUI " + replacement->sid);
    }
    expect_private_values_absent(hub.status().dump(), {"Secret", "PrivateUnknown", "PrivatePayload"});
    expect_private_values_absent(hub.stop(), {"Secret", "PrivateUnknown", "PrivatePayload"});
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, private_chat);
}
