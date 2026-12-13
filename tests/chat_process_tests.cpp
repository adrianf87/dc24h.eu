#include "chat_process_test_support.hpp"

#include <algorithm>

namespace {
using namespace chat_process_test;

void check_chat(const std::string& binary, const std::string& openssl) {
    AdcHub hub(binary, openssl, "dc24h-chat",
               {.api = true, .log_connections = true, .extra_sections = high_chat_budget});
    auto first = hub.connect();
    first->login("First", 1);
    auto second = hub.connect(true);
    second->login("Second", 2);
    expect_prefix(*first, "BINF " + second->sid + ' ');
    auto waiting = hub.connect();
    waiting->handshake();

    for (auto* sender : {first.get(), second.get()}) {
        const auto message = "BMSG " + sender->sid + R"( ChatPrivateŻółw\s😀\nline\\path)";
        sender->send(message + " ME01 XXSecretExtension PDSecretPayload");
        expect_line(*first, message + " ME1");
        expect_line(*second, message + " ME1");
    }
    // Existing FIFO orders public INF changes before subsequent chat frames.
    const auto rename = "BINF " + first->sid + " NIRenamed";
    const auto after_rename = "BMSG " + first->sid + " AfterRename ME0";
    first->send(rename);
    first->send(after_rename);
    for (auto* peer : {first.get(), second.get()}) {
        expect_line(*peer, rename);
        expect_line(*peer, after_rename);
    }
    for (const auto& message : {"BMSG " + first->sid + " PrivateGroup PM" + first->sid,
                               "FMSG " + first->sid + " +BASE PrivateFeature", std::string("HMSG PrivateHub")}) {
        first->send(message);
        expect_prefix(*first, "ISTA 125 ");
    }
    const auto direct = "DMSG " + first->sid + ' ' + second->sid + " PrivateDirect PM" + first->sid;
    first->send(direct);
    expect_line(*second, direct);
    const auto echo = "EMSG " + first->sid + ' ' + second->sid + " PrivateEcho PM" + first->sid;
    first->send(echo);
    expect_line(*first, echo);
    expect_line(*second, echo);

    second->send("BMSG " + second->sid + R"( Bad\q)");
    const auto recovery = "BMSG " + second->sid + " AfterSyntax";
    second->send(recovery);
    expect_line(*first, recovery);
    expect_line(*second, recovery);

    waiting->send(waiting->identity("Later", adc_identity(3)));
    const auto roster = waiting->read_roster();
    waiting->read_welcome("Later");
    require(std::none_of(roster.begin(), roster.end(), [](const auto& frame) { return frame.starts_with("BMSG "); }),
            "The pre-login client received an earlier chat frame");
    expect_prefix(*first, "BINF " + waiting->sid + ' ');
    expect_prefix(*second, "BINF " + waiting->sid + ' ');

    const auto previous_sid = second->sid;
    second.reset();
    expect_line(*first, "IQUI " + previous_sid);
    expect_line(*waiting, "IQUI " + previous_sid);
    auto replacement = hub.connect(true);
    replacement->login("Second", 2);
    require(replacement->sid != previous_sid, "The reconnected client reused its old SID");
    expect_prefix(*first, "BINF " + replacement->sid + ' ');
    expect_prefix(*waiting, "BINF " + replacement->sid + ' ');
    const auto reconnected = "BMSG " + first->sid + " Reconnected";
    first->send(reconnected);
    for (auto* peer : {first.get(), waiting.get(), replacement.get()}) {
        expect_line(*peer, reconnected);
    }

    replacement->send("BMSG " + first->sid + " SpoofPrivate");
    expect_prefix(*replacement, "ISTA 240 ");
    expect_prefix(*replacement, "IQUI " + replacement->sid + " MS");
    replacement->expect_eof();
    expect_line(*first, "IQUI " + replacement->sid);
    expect_line(*waiting, "IQUI " + replacement->sid);
    expect_private_values_absent(hub.status().dump(), {"ChatPrivate", "SecretExtension", "SecretPayload", "PrivateDirect"});
    expect_private_values_absent(hub.stop(), {"ChatPrivate", "SecretExtension", "SecretPayload", "PrivateDirect", "SpoofPrivate"});
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, check_chat);
}
