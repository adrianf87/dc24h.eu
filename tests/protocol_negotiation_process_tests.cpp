#include "chat_process_test_support.hpp"
#include "process_test_command.hpp"

namespace {
using namespace chat_process_test;
using Json = nlohmann::json;

void run_wire_corpus(const char* binary, const char* openssl, const fs::path& corpus) {
    const auto document = Json::parse(read_file(corpus));
    require(document.at("schema") == 1 && document.at("version") == "beta-0.6.9", "Unexpected corpus version");
    const auto& cases = document.at("cases");
    require(cases.size() == 4, "Expected four wire corpus cases");
    const auto status = [&](std::size_t case_index) {
        return "ISTA " + cases.at(case_index).at("status").get<std::string>() + ' ';
    };

    for (const bool encrypted : {false, true}) {
        AdcHub hub(binary, openssl, "dc24h-adc-corpus");
        auto peer = hub.connect(encrypted);
        peer->login(cases.at(0).at("nick").get<std::string>(), 191, {.fragmented = true});
        require(!peer->sid.empty(), "Missing SID after fragmented login");

        auto bad_cid = hub.connect(encrypted);
        bad_cid->handshake(true);
        auto mismatch = adc_identity(192);
        mismatch.cid = adc_identity(193).cid;
        bad_cid->send(bad_cid->identity("InvalidCID", mismatch));
        expect_prefix(*bad_cid, status(1));
        expect_prefix(*bad_cid, "IQUI " + bad_cid->sid);
        bad_cid->expect_eof();

        auto bad_sid = hub.connect(encrypted);
        bad_sid->handshake();
        bad_sid->send(cases.at(2).at("frame").get<std::string>());
        expect_prefix(*bad_sid, status(2));

        auto early = hub.connect(encrypted);
        early->send(cases.at(3).at("frame").get<std::string>());
        expect_prefix(*early, status(3));

        const auto marker = "BSTA " + peer->sid + " 000 CorpusAlive";
        peer->send(marker);
        expect_line(*peer, marker);
        hub.stop();
    }
}

void explicit_protocols(const char* binary, const char* openssl, bool ipv6) {
    AdcHub hub(binary, openssl, "dc24h-protocol", {
        .ipv6 = ipv6,
        .api = true,
        .log_connections = true,
        .log_chat = true,
    });
    auto peers = login_peers(hub, "ProtocolUser", {false, true, false}, {.ipv6 = ipv6});
    auto& active = *peers[0];
    auto& passive = *peers[1];
    auto& bystander = *peers[2];
    const auto before = hub.status();
    const auto tcp = ipv6 ? "TCP6" : "TCP4";
    int serial = 0;
    const auto fence = [&] {
        const auto wire = "BSTA " + bystander.sid + " 000 ProtocolFence" + std::to_string(++serial);
        bystander.send(wire);
        expect_all(peers, wire);
    };

    for (const auto& features : {std::string(tcp) + ",ADCS", std::string(tcp)}) {
        const auto update = "BINF " + active.sid + " SU" + features;
        active.send(update);
        expect_all(peers, update);
        for (const bool reverse : {false, true}) {
            auto& origin = reverse ? passive : active;
            auto& target = reverse ? active : passive;
            for (const bool echo : {false, true}) {
                for (const auto protocol : {"ADC/1.0", "ADCS/1.0", "future/1.0", "adcs/1.0", "ADCS/0.10"}) {
                    constexpr auto token = R"(ProtocolPrivate\sŻółw\\token)";
                    const auto command = std::string(echo ? "E" : "D") + (reverse ? "RCM" : "CTM");
                    const auto request = command + ' ' + origin.sid + ' ' + target.sid + ' ' + protocol + ' ' +
                                         (reverse ? "" : "001515 ") + token + " XXkeep";
                    origin.write_fragmented(request + '\n', 1);
                    expect_line(target, request);
                    if (echo) {
                        expect_line(origin, request);
                    }
                    fence();

                    for (const auto code : {"141", "142"}) {
                        const auto response = "DSTA " + target.sid + ' ' + origin.sid + ' ' + code +
                                              R"( Peer\snegotiation\sfailed PR)" + protocol + " TO" + token;
                        target.send(response + " XXNegotiationPrivateUnknown");
                        expect_line(origin, response);
                        fence();
                    }
                    if (reverse) {
                        const auto reply = "DCTM " + target.sid + ' ' + origin.sid + ' ' + protocol + " 001516 " + token;
                        target.send(reply);
                        expect_line(origin, reply);
                        fence();
                    }
                }
            }
        }
    }

    const auto after = hub.status();
    require(after.at("chat") == before.at("chat"), "Negotiation changed chat counters");
    require(after.at("search") == before.at("search"), "Negotiation changed search counters");
    expect_transfer_statistics(after, {{"ctm_received", 40}, {"ctm_routed", 40}, {"ctm_queued", 50},
        {"rcm_received", 20}, {"rcm_routed", 20}, {"rcm_queued", 30},
        {"peer_protocol_unsupported", 40}, {"peer_connection_failed", 40}});
    expect_private_values_absent(after.dump(), {"ProtocolPrivate", "NegotiationPrivateUnknown", hub.secret});

    passive.send("DSTA " + active.sid + ' ' + bystander.sid + " 141 Forged PRADCS/1.0 TOProtocolPrivate");
    require(passive.drain_until_closed().starts_with("ISTA 240 "), "Expected source SID rejection");
    for (auto* peer : {&active, &bystander}) {
        expect_line(*peer, "IQUI " + passive.sid);
    }
    const auto message = "BMSG " + active.sid + " ProtocolRecoveryChat";
    active.send(message);
    for (auto* peer : {&active, &bystander}) {
        expect_line(*peer, message);
    }
    expect_private_values_absent(hub.stop(), {"ProtocolPrivate", "NegotiationPrivateUnknown", hub.secret});
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const char* binary, const char* openssl) {
        run_wire_corpus(binary, openssl, DC24H_ADC_COMPATIBILITY_CORPUS);
        explicit_protocols(binary, openssl, false);
        if (cover_ipv6(ipv6_loopback_available(), ipv6_loopback_required(), std::cerr)) {
            explicit_protocols(binary, openssl, true);
        }
    });
}
