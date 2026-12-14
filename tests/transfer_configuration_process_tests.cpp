#include "transfer_process_test_support.hpp"

namespace {
using namespace transfer_process_test;
using Json = nlohmann::json;

const std::string quoted = R"(Future"\Protocol/1.0)";
const Arguments protocols{"ADC/1.0", "ADCS/1.0", "future/1.0", "adc/1.0", quoted, "ADC/0.10"};

std::string wire_protocol(std::string_view protocol) {
    std::string wire;
    for (const char ch : protocol) {
        if (ch == '\\') {
            wire += '\\';
        }
        wire += ch;
    }
    return wire;
}

void check_policy(const char* binary, const char* openssl, bool ipv6,
                  std::string_view policy, const Arguments& allowed_protocols) {
    const std::string policy_line = "allowed_protocols=" + std::string(policy) + '\n';
    const std::string settings = "[security]\nmax_frames_per_second=100000\n[transfers]\n" + policy_line +
        "request_rate=7\nrequest_burst=40\nrequest_byte_rate=70000\nrequest_byte_burst=131072\n"
        "incoming_rate=11\nincoming_burst=50\nincoming_byte_rate=200000\nincoming_byte_burst=262144\n";
    TransferPeers fixture(binary, openssl, "dc24h-transfer-policy", ipv6, settings);
    const auto a = fixture.login("LimitsUser", 1, false, true);
    const auto b = fixture.login("LimitsUser", 2, true, true);
    const auto c = fixture.login("LimitsUser", 3, false, true);

    const bool any = policy == "any";
    const auto allows = [&](const std::string& protocol) {
        return any || std::ranges::find(allowed_protocols, protocol) != allowed_protocols.end();
    };
    Json expected{
        {"ctm_enabled", true}, {"rcm_enabled", true}, {"guest_initiate", true}, {"guest_receive", true},
        {"request_rate", 7}, {"request_burst", 40}, {"request_byte_rate", 70000}, {"request_byte_burst", 131072},
        {"incoming_rate", 11}, {"incoming_burst", 50}, {"incoming_byte_rate", 200000}, {"incoming_byte_burst", 262144},
        {"allowed_protocols", any ? Json("any") : Json(allowed_protocols)}
    };
    require(fixture.hub.status().at("transfers").at("configuration") == expected,
            "Unexpected effective transfer configuration for " + std::string(policy));

    const auto passive = "BINF " + b->sid + " SU";
    fixture.exchange(*b, {passive}, {{a.get(), {passive}}, {b.get(), {passive}}, {c.get(), {passive}}});
    for (const bool reverse : {false, true}) {
        auto& origin = reverse ? *b : *a;
        auto& target = reverse ? *a : *b;
        for (const char scope : {'D', 'E'}) {
            const auto command = scope + std::string(reverse ? "RCM" : "CTM");
            for (const auto& protocol : protocols) {
                const auto frame = command + ' ' + origin.sid + ' ' + target.sid + ' ' + wire_protocol(protocol) +
                    (reverse ? "" : " 01515") + " ConfigurationPrivateToken";
                Audience expected_audience;
                if (allows(protocol)) {
                    expected_audience[&target] = {frame};
                    if (scope == 'E') {
                        expected_audience[&origin] = {frame};
                    }
                } else {
                    expected_audience[&origin] = {R"(ISTA 125 Connection\sprotocol\snot\spermitted FC)" + command};
                }
                fixture.exchange(origin, {frame}, expected_audience);
            }
        }
    }

    const auto report = "DSTA " + b->sid + ' ' + a->sid +
        " 141 PeerReport PRfuture/1.0 TOConfigurationPrivateToken";
    fixture.exchange(*b, {report}, {{a.get(), {report}}});
    const auto snapshot = fixture.hub.status();
    const auto& stats = snapshot.at("transfers").at("statistics");
    const auto admitted = 2 * std::ranges::count_if(protocols, allows);
    for (const std::string kind : {"ctm_", "rcm_"}) {
        require(stats.at(kind + "received") == 12 && stats.at(kind + "routed") == admitted &&
                stats.at(kind + "rejected") == 12 - admitted && stats.at(kind + "rate_limited") == 0,
                "Unexpected " + kind + "policy counters for " + std::string(policy));
    }
    require(stats.at("peer_protocol_unsupported") == 1, "Peer diagnostic was not counted");
    expect_private_values_absent(snapshot.dump(), {"ConfigurationPrivateToken", "LimitsUser", fixture.hub.secret,
                                                   fixture.hub.config_path().parent_path().string()});

    const auto& ini = fixture.hub.config_path();
    auto edited = read_file(ini);
    const auto replace = [&](std::string_view old, std::string_view replacement) {
        const auto offset = edited.find(old);
        require(offset != edited.npos, "Missing initial transfer setting in fixture INI");
        edited.replace(offset, old.size(), replacement);
    };
    replace(policy_line, "allowed_protocols=none\n");
    replace("request_rate=7\n", "request_rate=13\n");
    write_private_file(ini, edited);
    require(fixture.hub.status().at("transfers").at("configuration") == expected,
            "Editing the INI changed the running transfer policy");
    expect_private_values_absent(fixture.hub.stop(), {"ConfigurationPrivateToken"});

    expected["allowed_protocols"] = Json::array();
    expected["request_rate"] = 13;
    require(fixture.hub.status_after_restart(binary).at("transfers").at("configuration") == expected,
            "Restart did not apply edited transfer configuration");
}

std::string protocol_list(int count) {
    std::string result = "P/0";
    for (int i = 1; i < count; ++i) {
        result += ",P/" + std::to_string(i);
    }
    return result;
}

void check_policy_inputs(const char* binary) {
    const TestDirectory directory("dc24h-transfer-policy-input");
    const auto ini = directory.path / "hub.ini";
    const auto check = [&](std::string_view config, bool valid) {
        write_private_file(ini, "[transfers]\n" + std::string(config));
        const auto result = capture({binary, "--config", ini.string(), "--check-config"}, 3s);
        require((result.status == 0) == valid, "Unexpected transfer config check result for " + std::string(config));
    };
    for (const auto& policy : Arguments{"", " ", "any,ADC/1.0", "ADC/1.0,none", "ADC/1.0,", ",ADC/1.0",
             "ADC/1.0,,ADCS/1.0", "ADC/1.0,ADC/1.0", "ADC /1.0", "żółw/1.0", std::string(33, 'x'), protocol_list(17)}) {
        check("allowed_protocols=" + policy + '\n', false);
    }
    check("allowed_protocols=any\nallowed_protocols=none\n", false);
    for (const auto& policy : Arguments{"any", "none", std::string(32, 'x'), protocol_list(16)}) {
        check("allowed_protocols=" + policy + '\n', true);
    }
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const char* binary, const char* openssl) {
        for (const bool ipv6 : {false, true}) {
            check_policy(binary, openssl, ipv6, "any", {});
            check_policy(binary, openssl, ipv6, "none", {});
            check_policy(binary, openssl, ipv6, "ADC/1.0", {"ADC/1.0"});
            check_policy(binary, openssl, ipv6, "ADCS/1.0", {"ADCS/1.0"});
            check_policy(binary, openssl, ipv6, "ADC/1.0, ADCS/1.0", {"ADC/1.0", "ADCS/1.0"});
            check_policy(binary, openssl, ipv6, quoted, {quoted});
            check_policy(binary, openssl, ipv6, "adc/1.0", {"adc/1.0"});
        }
        check_policy_inputs(binary);
    });
}
