#include "adc_process_test_hub.hpp"
#include "beta_test_support.hpp"

#include <algorithm>
#include <map>
#include <set>

namespace {
using namespace beta_test;
using Audience = std::map<const AdcPeer*, std::vector<std::string>>;

void broadcast(const std::vector<AdcPeer*>& peers, AdcPeer& source, const std::string& line) {
    source.send(line);
    for (auto* peer : peers) {
        expect_line(*peer, line);
    }
}

void wave(const std::vector<AdcPeer*>& peers, AdcPeer& first, const std::string& first_frame,
          AdcPeer& second, const std::string& second_frame, const Audience& audience) {
    const auto fence_a = "BSTA " + first.sid + " 000 RoutingFenceA";
    const auto fence_b = "BSTA " + second.sid + " 000 RoutingFenceB";
    first.write(first_frame + '\n' + fence_a + '\n');
    second.write(second_frame + '\n' + fence_b + '\n');
    for (auto* peer : peers) {
        std::set<std::string> fences;
        std::vector<std::string> messages;
        while (fences.size() < 2) {
            const auto line = peer->line();
            if (line == fence_a || line == fence_b) {
                fences.insert(line);
            } else {
                messages.push_back(line);
            }
        }
        const auto expected = audience.contains(peer) ? audience.at(peer) : std::vector<std::string>{};
        require(std::is_permutation(messages.begin(), messages.end(), expected.begin(), expected.end()),
                "Wrong SID audience for " + peer->sid);
    }
}

void run(const std::string& binary, const std::string& openssl, bool ipv6) {
    AdcHub hub(binary, openssl, "dc24h-routing", {.ipv6 = ipv6, .api = true,
        .log_connections = true, .log_chat = true});
    std::vector<AdcPeer*> peers;
    const auto login = [&](unsigned seed, bool encrypted) {
        auto peer = hub.connect(encrypted);
        peer->login("RoutingUser" + std::to_string(seed), seed, {.ipv6 = ipv6});
        for (auto* old : peers) {
            expect_prefix(*old, "BINF " + peer->sid + ' ');
        }
        peers.push_back(peer.get());
        return peer;
    };
    auto a = login(1, false);
    auto b = login(2, true);
    auto c = login(3, false);
    auto d = login(4, true);
    auto bystander = login(5, false);
    for (auto* active : {a.get(), d.get()}) {
        broadcast(peers, *active, "BINF " + active->sid + " SUTCP" + (ipv6 ? "6" : "4"));
    }
    const auto before = hub.status();
    const std::string token = "SameRoutingPrivateToken";
    const auto offer = "ECTM " + a->sid + ' ' + b->sid + " ADC/1.0 01515 " + token + " XXPairPrivateA";
    const auto reverse = "ERCM " + c->sid + ' ' + d->sid + " ADC/1.0 " + token + " XXPairPrivateC";
    wave(peers, *a, offer, *c, reverse, {{a.get(), {offer}}, {b.get(), {offer}}, {c.get(), {reverse}}, {d.get(), {reverse}}});

    const auto reply = "DCTM " + d->sid + ' ' + c->sid + " ADC/1.0 01516 " + token;
    const auto second = "DCTM " + a->sid + ' ' + b->sid + " ADCS/1.0 01517 " + token;
    wave(peers, *d, reply, *a, second, {{c.get(), {reply}}, {b.get(), {second}}});

    a->send("ECTM " + a->sid + " ZZZZ ADC/1.0 1515 " + token);
    expect_line(*a, R"(ISTA 140 CTM\srecipient\sunavailable FCECTM)");
    c->send("ERCM " + c->sid + " ZZZZ ADC/1.0 " + token);
    expect_line(*c, R"(ISTA 140 RCM\srecipient\sunavailable FCERCM)");
    const auto old_sid = b->sid;
    std::erase(peers, b.get());
    b.reset();
    for (auto* peer : peers) {
        expect_line(*peer, "IQUI " + old_sid);
    }
    const auto replacement = login(6, true);
    require(replacement->sid != old_sid);
    a->send("DCTM " + a->sid + ' ' + old_sid + " ADC/1.0 1515 " + token);
    expect_line(*a, R"(ISTA 140 CTM\srecipient\sunavailable FCDCTM)");
    const auto fresh = "DCTM " + a->sid + ' ' + replacement->sid + " ADC/1.0 1515 " + token;
    const auto requested = "DRCM " + c->sid + ' ' + d->sid + " future/1.0 " + token;
    wave(peers, *a, fresh, *c, requested, {{replacement.get(), {fresh}}, {d.get(), {requested}}});

    const auto after = hub.status();
    require(after.at("chat") == before.at("chat") && after.at("search") == before.at("search"));
    expect_transfer_statistics(after, {{"ctm_received", 6}, {"ctm_routed", 4}, {"ctm_rejected", 2},
        {"ctm_queued", 5}, {"rcm_received", 3}, {"rcm_routed", 2}, {"rcm_rejected", 1}, {"rcm_queued", 3}});
    expect_private_values_absent(after.dump(), {"RoutingPrivateToken", "PairPrivateA", "PairPrivateC", hub.secret});

    a->send("ECTM " + d->sid + ' ' + c->sid + " ADC/1.0 1515 " + token);
    require(a->drain_until_closed().starts_with("ISTA 240 "));
    std::erase(peers, a.get());
    for (auto* peer : peers) {
        expect_line(*peer, "IQUI " + a->sid);
    }
    broadcast(peers, *bystander, "BMSG " + bystander->sid + " RoutingRecoveryChat");
    expect_private_values_absent(hub.stop(), {token, "PairPrivateA", "PairPrivateC", hub.secret});
}
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        process_test::require(argc == 3, "Usage: connection_routing_process_tests HUB OPENSSL");
        run(argv[1], argv[2], false);
        if (process_test::ipv6_loopback_available()) {
            run(argv[1], argv[2], true);
        } else {
            process_test::require(!process_test::ipv6_loopback_required(), "IPv6 loopback is required");
        }
    });
}
