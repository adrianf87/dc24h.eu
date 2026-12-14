#include "transfer_process_test_support.hpp"

namespace {
using namespace transfer_process_test;

void check_core(const char* binary, const char* openssl, bool encrypted) {
    TransferPeers fixture(binary, openssl, "dc24h-transfer-core", false);
    const auto source = fixture.login("TransferSource", 1, encrypted);
    const auto target = fixture.login("TransferTarget", 2, false);
    const auto bystander = fixture.login("TransferBystander", 3, false);
    const auto before = fixture.hub.status();
    for (const std::string kind : {"DCTM", "ECTM", "DRCM", "ERCM"}) {
        const bool ctm = kind.ends_with("CTM");
        const auto frame = kind + ' ' + source->sid + ' ' + target->sid + " ADC/1.0 " + (ctm ? "1515 " : "") +
                           "CoordinationPrivateToken";
        const std::string reason = ctm ? R"(ISTA 100 CTM\ssender\sis\snot\sTCP\sactive FC)" :
                                      R"(ISTA 100 RCM\srequires\spassive\ssender\sand\sactive\srecipient FC)";
        fixture.exchange(*source, {frame}, {{source.get(), {reason + kind}}});
    }
    const auto after = fixture.hub.status();
    expect_chat_search_unchanged(before, after);
    expect_transfer_statistics(after, {{"ctm_received", 2}, {"ctm_rejected", 2}, {"rcm_received", 2}, {"rcm_rejected", 2}});
    expect_private_values_absent(after.dump(), {"CoordinationPrivate"});
    const auto waiting = fixture.hub.connect();
    waiting->handshake();
    waiting->send("DRCM " + waiting->sid + ' ' + target->sid + " ADC/1.0 CoordinationPrivateToken");
    require(waiting->drain_until_closed().starts_with("ISTA 244 "), "Pending peer sent a transfer request");
    fixture.broadcast(*source, "BMSG " + source->sid + " ChatAfterTransferBoundary");
    source->send("DCTM " + target->sid + ' ' + bystander->sid + " ADC/1.0 1515 CoordinationPrivateToken");
    require(source->drain_until_closed().starts_with("ISTA 240 "), "Transfer request accepted the wrong source");
    fixture.remove(*source);
    fixture.quit(source->sid);
    expect_private_values_absent(fixture.hub.stop(), {"CoordinationPrivate", fixture.hub.secret});
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const auto* binary, const auto* openssl) {
        for (const bool encrypted : {false, true}) {
            check_core(binary, openssl, encrypted);
        }
    });
}
