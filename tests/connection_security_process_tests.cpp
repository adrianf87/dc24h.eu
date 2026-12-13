#include "adc_process_test_hub.hpp"
#include "beta_test_support.hpp"
#include "process_test_command.hpp"

#include <algorithm>
#include <map>

namespace {
using namespace beta_test;
using Audience = std::map<const AdcPeer*, std::vector<std::string>>;
constexpr auto private_token = "SecurityPrivateToken";

struct Fixture {
    AdcHub hub;
    const std::string suffix;
    std::vector<std::unique_ptr<AdcPeer>> users;
    std::vector<AdcPeer*> peers;

    Fixture(const std::string& binary, const std::string& openssl, bool ipv6, std::string policy = {})
        : hub(binary, openssl, "dc24h-connection-security", {.ipv6 = ipv6, .api = true,
              .log_connections = true, .log_chat = true, .extra_sections = "[transfers]\n" + policy}),
          suffix(ipv6 ? "6" : "4") {
        for (unsigned seed = 1; seed <= 3; ++seed) {
            auto peer = hub.connect(seed == 2);
            peer->login("ConnectionSecurityUser" + std::to_string(seed), seed, {.ipv6 = ipv6});
            for (auto* old : peers) {
                expect_prefix(*old, "BINF " + peer->sid + ' ');
            }
            peers.push_back(peer.get());
            users.push_back(std::move(peer));
        }
        auto& active = *peers[0];
        broadcast(active, "BINF " + active.sid + " SUTCP" + suffix);
    }

    void broadcast(AdcPeer& source, const std::string& frame) {
        source.send(frame);
        for (auto* peer : peers) {
            expect_line(*peer, frame);
        }
    }

    void exchange(AdcPeer& source, const std::string& frame, const Audience& audience) {
        const auto fence = "BSTA " + source.sid + " 000 SecurityFence";
        source.write(frame.substr(0, 3));
        source.write(frame.substr(3) + '\n' + fence + '\n');
        for (auto* peer : peers) {
            std::vector<std::string> seen;
            for (auto line = peer->line(); line != fence; line = peer->line()) {
                seen.push_back(std::move(line));
            }
            require(seen == (audience.contains(peer) ? audience.at(peer) : std::vector<std::string>{}),
                    "Unexpected transfer response for " + peer->sid);
        }
    }
};

void check_policy(const std::string& binary, const std::string& openssl, bool ipv6) {
    struct Policy { std::string setting, disabled, reason; };
    for (const Policy& policy : {
            Policy{"ctm_enabled=off", "CTM", R"(Connection\soperation\sis\sdisabled)"},
            Policy{"rcm_enabled=off", "RCM", R"(Connection\soperation\sis\sdisabled)"},
            Policy{"guest_initiate=off", "", R"(Connection\soperation\snot\spermitted)"},
            Policy{"guest_receive=off", "", R"(Connection\soperation\snot\spermitted)"}}) {
        Fixture fixture(binary, openssl, ipv6, policy.setting + '\n');
        auto& active = *fixture.peers[0];
        auto& passive = *fixture.peers[1];
        const auto before = fixture.hub.status();
        for (const std::string command : {"CTM", "RCM"}) {
            auto& source = command == "CTM" ? active : passive;
            auto& target = command == "CTM" ? passive : active;
            for (const char scope : {'D', 'E'}) {
                const auto type = scope + command;
                const auto frame = type + ' ' + source.sid + ' ' + target.sid + " ADCS/1.0 " +
                                   (command == "CTM" ? "01515 " : "") + private_token;
                Audience expected;
                if (policy.disabled.empty() || policy.disabled == command) {
                    expected[&source] = {"ISTA 125 " + policy.reason + " FC" + type};
                } else {
                    expected[&target] = {frame};
                    if (scope == 'E') {
                        expected[&source] = {frame};
                    }
                }
                fixture.exchange(source, frame, expected);
            }
        }
        auto& source = policy.disabled == "RCM" ? passive : active;
        auto& target = policy.disabled == "RCM" ? active : passive;
        fixture.broadcast(source, "BINF " + source.sid + " CT1 APAdmin SUADCS" +
                          (&source == &active ? ",TCP" + fixture.suffix : ""));
        const std::string command = policy.disabled.empty() ? "CTM" : policy.disabled;
        fixture.exchange(source, "D" + command + ' ' + source.sid + ' ' + target.sid + " ADC/1.0 " +
                         (command == "CTM" ? "1515 " : "") + private_token,
                         {{&source, {"ISTA 125 " + policy.reason + " FCD" + command}}});
        const auto after = fixture.hub.status();
        require(before.at("chat") == after.at("chat") && before.at("search") == after.at("search"));
        expect_private_values_absent(after.dump(), {private_token});
        fixture.broadcast(active, "BMSG " + active.sid + " SecurityRecovery");
        expect_private_values_absent(fixture.hub.stop(), {private_token, fixture.hub.secret});
    }
}

void check_endpoints(const std::string& binary, const std::string& openssl, bool ipv6) {
    Fixture fixture(binary, openssl, ipv6);
    auto& active = *fixture.peers[0];
    auto& passive = *fixture.peers[1];
    auto& other = *fixture.peers[2];
    for (const std::string port : {"0", "-1", "65536", "9223372036854775808"}) {
        const auto frame = "ECTM " + active.sid + ' ' + passive.sid + " ADC/1.0 " + port + ' ' + private_token;
        const Audience rejected{{&active, {R"(ISTA 100 Invalid\sconnection\srequest FCECTM)"}}};
        fixture.exchange(active, frame, port == "9223372036854775808" ? Audience{} : rejected);
    }
    for (const std::string port : {"00001", "65535"}) {
        const auto frame = "DCTM " + active.sid + ' ' + passive.sid + " ADC/1.0 " + port + ' ' + private_token;
        fixture.exchange(active, frame, {{&passive, {frame}}});
    }
    const auto request = [&](const std::string& target) {
        return "DCTM " + active.sid + ' ' + target + " ADC/1.0 1515 " + private_token;
    };
    fixture.exchange(active, request("ZZZZ"), {{&active, {R"(ISTA 140 CTM\srecipient\sunavailable FCDCTM)"}}});
    fixture.exchange(active, request(active.sid), {{&active, {R"(ISTA 100 Invalid\sconnection\srequest FCDCTM)"}}});
    const std::string foreign = ipv6 ? "2001:db8::1" : "192.0.2.99";
    other.send("BINF " + other.sid + " I" + fixture.suffix + foreign);
    require(other.drain_until_closed().starts_with("ISTA 246 "));
    std::erase(fixture.peers, &other);
    for (auto* peer : fixture.peers) {
        expect_line(*peer, "IQUI " + other.sid);
    }
    passive.send(request(active.sid));
    require(passive.drain_until_closed().starts_with("ISTA 240 "));
    expect_line(active, "IQUI " + passive.sid);
    expect_private_values_absent(fixture.hub.status().dump(), {private_token});
    expect_private_values_absent(fixture.hub.stop(), {private_token, foreign});
}

void check_switches(const std::string& binary) {
    const TestDirectory directory("dc24h-transfer-config");
    const auto ini = directory.path / "hub.ini";
    const auto check = [&](const std::string& entries) {
        write_private_file(ini, "[transfers]\n" + entries);
        return capture({binary, "--config", ini.string(), "--check-config"});
    };
    for (const std::string key : {"ctm_enabled", "rcm_enabled", "guest_initiate", "guest_receive"}) {
        for (const auto* value : {"on", "off"}) {
            check(key + '=' + value + '\n').expect(0);
        }
        for (const auto* value : {"true", "1", "ON", ""}) {
            check(key + '=' + value + '\n').expect(2);
        }
        check(key + "=on\n" + key + "=off\n").expect(2);
    }
}
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        process_test::require(argc == 3, "Usage: connection_security_process_tests HUB OPENSSL");
        check_switches(argv[1]);
        check_policy(argv[1], argv[2], false);
        check_endpoints(argv[1], argv[2], false);
        if (process_test::ipv6_loopback_available()) {
            check_policy(argv[1], argv[2], true);
            check_endpoints(argv[1], argv[2], true);
        } else {
            process_test::require(!process_test::ipv6_loopback_required(), "IPv6 loopback is required");
        }
    });
}
