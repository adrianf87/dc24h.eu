#include "adc_process_test_hub.hpp"

#include <iostream>

namespace {
using namespace process_test;

void routing_recovery_and_privacy(const std::string& binary, const std::string& openssl, bool ipv6, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-ctm",
               {.ipv6 = ipv6, .api = true, .log_connections = true, .log_chat = true});
    auto login = [&](unsigned seed, std::initializer_list<AdcPeer*> observers) {
        auto peer = hub.connect(encrypted);
        peer->login("CtmUser" + std::to_string(seed), seed, {.ipv6 = ipv6});
        for (auto* observer : observers) {
            expect_prefix(*observer, "BINF " + peer->sid + ' ');
        }
        return peer;
    };
    auto source = login(1, {});
    auto target = login(2, {source.get()});
    auto other = login(3, {source.get(), target.get()});
    const auto before = hub.status();

    auto expect_broadcast = [&](const std::string& frame) {
        for (auto* peer : {source.get(), target.get(), other.get()}) {
            expect_line(*peer, frame);
        }
    };
    // A broadcast after each request detects extra frames delivered to any peer.
    auto fence = [&] {
        const auto frame = "BSTA " + other->sid + " 000 CtmFence";
        other->send(frame);
        expect_broadcast(frame);
    };
    auto update = [&](const std::string& feature) {
        const auto frame = "BINF " + source->sid + " SU" + feature + (ipv6 ? '6' : '4');
        source->send(frame);
        expect_broadcast(frame);
    };
    struct Ctm {
        std::string kind = "DCTM";
        std::string protocol = "ADC/1.0";
        std::string port = "01515";
        std::string token = R"(CtmSecret\stoken)";
        std::string recipient{};
    };
    auto ctm = [&](const Ctm& frame = {}) {
        return frame.kind + ' ' + source->sid + ' ' + (frame.recipient.empty() ? target->sid : frame.recipient) +
               ' ' + frame.protocol + ' ' + frame.port + ' ' + frame.token;
    };

    source->send(ctm());
    expect_line(*source, R"(ISTA 100 CTM\ssender\sis\snot\sTCP\sactive FCDCTM)");
    fence();
    update("UDP");
    source->send(ctm());
    expect_prefix(*source, R"(ISTA 100 CTM\ssender)");
    fence();
    update("TCP");
    for (const auto& frame : {ctm(), ctm({.kind = "ECTM", .protocol = "ADCS/1.0"}), ctm({.protocol = "future/1.0"})}) {
        const auto wire = frame + " XXopaque XXagain";
        const auto fragmented = wire + '\n';
        for (const char& byte : fragmented) {
            source->write(std::string_view(&byte, 1));
        }
        expect_line(*target, wire);
        if (wire.starts_with("ECTM ")) {
            expect_line(*source, wire);
        }
        fence();
    }
    const std::array invalid = {
        ctm({.port = "0"}),
        ctm({.port = "65536"}),
        ctm({.token = std::string(129, 'T')}),
        ctm({.protocol = R"(bad\sprotocol)"}),
        ctm() + " XX" + std::string(2048, 'x'),
        "BCTM " + source->sid + " ADC/1.0 1515 CtmSecret",
        "FCTM " + source->sid + " +TCP4 ADC/1.0 1515 CtmSecret",
        ctm({.recipient = source->sid})
    };
    for (const auto& wire : invalid) {
        source->send(wire);
        expect_prefix(*source, R"(ISTA 100 Invalid\sconnection\srequest FC)");
        fence();
    }
    source->send(ctm({.kind = "ECTM", .recipient = "ZZZZ"}));
    expect_line(*source, R"(ISTA 140 CTM\srecipient\sunavailable FCECTM)");
    fence();
    source->send("DRCM " + source->sid + ' ' + target->sid + " ADC/1.0 CtmSecret");
    expect_line(*source, R"(ISTA 100 RCM\srequires\spassive\ssender\sand\sactive\srecipient FCDRCM)");
    fence();

    const auto after = hub.status();
    require(after.at("chat") == before.at("chat"), "CTM changed chat statistics");
    require(after.at("search") == before.at("search"), "CTM changed search statistics");
    expect_transfer_statistics(after, {{"ctm_received", 14}, {"ctm_routed", 3}, {"ctm_rejected", 11},
                                       {"ctm_queued", 4}, {"rcm_received", 1}, {"rcm_rejected", 1}});
    expect_private_values_absent(after.dump(), {"CtmSecret", "opaque", hub.secret});

    const auto old_sid = target->sid;
    target.reset();
    expect_line(*source, "IQUI " + old_sid);
    expect_line(*other, "IQUI " + old_sid);
    target = login(4, {source.get(), other.get()});
    require(target->sid != old_sid, "Reconnected peer reused its old SID");
    source->send(ctm({.recipient = old_sid}));
    expect_prefix(*source, "ISTA 140 ");
    fence();
    const auto recovered = ctm();
    source->send(recovered);
    expect_line(*target, recovered);
    fence();

    auto waiting = hub.connect(encrypted);
    waiting->handshake();
    waiting->send("DCTM " + waiting->sid + ' ' + target->sid + " ADC/1.0 1515 CtmSecret");
    require(waiting->drain_until_closed().starts_with("ISTA 244 "), "Expected login-stage CTM rejection");
    source->send("DCTM " + target->sid + ' ' + other->sid + " ADC/1.0 1515 CtmSecret");
    require(source->drain_until_closed().starts_with("ISTA 240 "), "Expected spoofed CTM sender rejection");
    for (auto* peer : {target.get(), other.get()}) {
        expect_line(*peer, "IQUI " + source->sid);
    }
    const auto chat = "BMSG " + target->sid + " CtmRecoveryChat";
    target->send(chat);
    expect_line(*target, chat);
    expect_line(*other, chat);
    expect_private_values_absent(hub.stop(), {"CtmSecret", "opaque", hub.secret});
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 3, "Expected the hub and OpenSSL executables");
        ::signal(SIGPIPE, SIG_IGN);
        const bool has_ipv6 = ipv6_loopback_available();
        if (!has_ipv6) {
            require(!ipv6_loopback_required(),
                    "IPv6 ::1 is unavailable and full dual-stack coverage is required");
            std::cerr << "SKIP IPv6 CTM cases because ::1 is unavailable. "
                         "Set DC24H_REQUIRE_IPV6_LOOPBACK=1 to require IPv6 coverage.\n";
        }

        bool passed = true;
        for (const bool ipv6 : {false, true}) {
            if (ipv6 && !has_ipv6) {
                break;
            }
            for (const bool encrypted : {false, true}) {
                const auto scenario = std::string(ipv6 ? "IPv6 " : "IPv4 ") + (encrypted ? "ADCS" : "ADC");
                try {
                    routing_recovery_and_privacy(argv[1], argv[2], ipv6, encrypted);
                    std::cout << scenario << " passed\n";
                } catch (const std::exception& error) {
                    std::cerr << scenario << " failed. " << error.what() << '\n';
                    passed = false;
                }
            }
        }
        return passed ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
