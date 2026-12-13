#include "adc_process_test_hub.hpp"

#include <iostream>

namespace {
using namespace process_test;

void reverse_routing(const std::string& binary, const std::string& openssl, bool ipv6, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-rcm",
               {.ipv6 = ipv6, .api = true, .log_connections = true, .log_chat = true});
    auto login = [&](unsigned seed, std::initializer_list<AdcPeer*> observers) {
        auto peer = hub.connect(encrypted);
        peer->login("RcmUser" + std::to_string(seed), seed, {.ipv6 = ipv6});
        for (auto* observer : observers) {
            expect_prefix(*observer, "BINF " + peer->sid + ' ');
        }
        return peer;
    };
    auto source = login(1, {});
    auto target = login(2, {source.get()});
    auto other = login(3, {source.get(), target.get()});
    const auto before = hub.status();

    auto broadcast = [&](AdcPeer& sender, const std::string& frame) {
        sender.send(frame);
        for (auto* peer : {source.get(), target.get(), other.get()}) {
            expect_line(*peer, frame);
        }
    };
    auto update = [&](AdcPeer& peer, const std::string& features) {
        broadcast(peer, "BINF " + peer.sid + " SU" + features);
    };
    auto fence = [&] { broadcast(*other, "BSTA " + other->sid + " 000 RcmFence"); };

    struct Rcm {
        std::string kind = "DRCM";
        std::string protocol = "ADC/1.0";
        std::string token = R"(RcmSecret\stoken)";
        std::string recipient{};
    };
    auto rcm = [&](const Rcm& frame = {}) {
        return frame.kind + ' ' + source->sid + ' ' + (frame.recipient.empty() ? target->sid : frame.recipient) +
               ' ' + frame.protocol + ' ' + frame.token;
    };
    auto expect_denied = [&] {
        source->send(rcm());
        expect_line(*source, R"(ISTA 100 RCM\srequires\spassive\ssender\sand\sactive\srecipient FCDRCM)");
        fence();
    };

    const std::string tcp = ipv6 ? "TCP6" : "TCP4";
    const std::string udp = ipv6 ? "UDP6" : "UDP4";
    expect_denied();
    update(*target, udp);
    expect_denied();
    update(*target, tcp);
    update(*target, ipv6 ? "TCP4" : "TCP6");
    expect_denied();
    update(*target, tcp);

    for (const Rcm& request : {Rcm{}, Rcm{.kind = "ERCM", .protocol = "ADCS/1.0"}, Rcm{.protocol = "future/1.0"}}) {
        const auto wire = rcm(request) + " XXopaque XXrepeat TOextension";
        source->write_fragmented(wire + '\n', 1);
        expect_line(*target, wire);
        if (request.kind == "ERCM") {
            expect_line(*source, wire);
        }
        const auto response = "DCTM " + target->sid + ' ' + source->sid + ' ' + request.protocol + " 01515 " + request.token;
        target->send(response);
        expect_line(*source, response);
        fence();
    }

    update(*source, tcp);
    expect_denied();
    update(*source, udp);
    source->send(rcm());
    expect_line(*target, rcm());
    fence();
    for (const auto& wire : {rcm({.protocol = R"(bad\sprotocol)"}), rcm({.token = std::string(129, 'T')}),
                            rcm() + " XX" + std::string(2048, 'x'), "BRCM " + source->sid + " ADC/1.0 RcmSecret",
                            "FRCM " + source->sid + " +TCP4 ADC/1.0 RcmSecret", rcm({.recipient = source->sid})}) {
        source->send(wire);
        expect_prefix(*source, R"(ISTA 100 Invalid\sconnection\srequest FC)");
        fence();
    }
    source->send(rcm({.kind = "ERCM", .recipient = "ZZZZ"}));
    expect_line(*source, R"(ISTA 140 RCM\srecipient\sunavailable FCERCM)");
    fence();
    update(*target, "");
    expect_denied();
    update(*target, tcp);

    const auto after = hub.status();
    require(after.at("search") == before.at("search"), "RCM changed search statistics");
    require(after.at("chat") == before.at("chat"), "RCM changed chat statistics");
    expect_transfer_statistics(after, {{"ctm_received", 3}, {"ctm_routed", 3}, {"ctm_queued", 3},
                                       {"rcm_received", 16}, {"rcm_routed", 4}, {"rcm_rejected", 12}, {"rcm_queued", 5}});
    expect_private_values_absent(after.dump(), {"RcmSecret", "opaque", hub.secret});

    const auto old_sid = target->sid;
    target.reset();
    expect_line(*source, "IQUI " + old_sid);
    expect_line(*other, "IQUI " + old_sid);
    target = login(4, {source.get(), other.get()});
    update(*target, tcp);
    source->send(rcm({.recipient = old_sid}));
    expect_prefix(*source, "ISTA 140 ");
    fence();
    source->send(rcm());
    expect_line(*target, rcm());
    fence();

    auto waiting = hub.connect(encrypted);
    waiting->handshake();
    waiting->send("DRCM " + waiting->sid + ' ' + target->sid + " ADC/1.0 RcmSecret");
    require(waiting->drain_until_closed().starts_with("ISTA 244 "), "Expected login-stage RCM rejection");
    source->send("DRCM " + target->sid + ' ' + other->sid + " ADC/1.0 RcmSecret");
    require(source->drain_until_closed().starts_with("ISTA 240 "), "Expected mismatched RCM sender rejection");
    for (auto* peer : {target.get(), other.get()}) {
        expect_line(*peer, "IQUI " + source->sid);
    }
    const auto chat = "BMSG " + target->sid + " RcmRecoveryChat";
    target->send(chat);
    expect_line(*target, chat);
    expect_line(*other, chat);
    expect_private_values_absent(hub.stop(), {"RcmSecret", "opaque", hub.secret});
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 3, "Expected the hub and OpenSSL executables");
        ::signal(SIGPIPE, SIG_IGN);
        const bool has_ipv6 = ipv6_loopback_available();
        if (!has_ipv6) {
            require(!ipv6_loopback_required(), "IPv6 ::1 is unavailable and full dual-stack coverage is required");
            std::cerr << "SKIP IPv6 RCM cases because ::1 is unavailable\n";
        }
        for (const bool ipv6 : {false, true}) {
            if (ipv6 && !has_ipv6) {
                break;
            }
            for (const bool encrypted : {false, true}) {
                std::cout << (ipv6 ? "IPv6 " : "IPv4 ") << (encrypted ? "ADCS" : "ADC") << std::endl;
                reverse_routing(argv[1], argv[2], ipv6, encrypted);
            }
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
