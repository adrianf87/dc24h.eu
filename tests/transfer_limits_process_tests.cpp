#include "transfer_process_test_support.hpp"

namespace {
using namespace transfer_process_test;
constexpr auto frame_budget = "[security]\nmax_frames_per_second=100000\n[transfers]\n";

void source_budget(const char* binary, const char* openssl, bool ipv6) {
    TransferPeers fixture(binary, openssl, "dc24h-transfer-limits", ipv6,
                          std::string(frame_budget) + "request_rate=1\nrequest_burst=1\n");
    const auto a = fixture.login("LimitsUser", 1, false, true);
    const auto b = fixture.login("LimitsUser", 2, true, true);
    const auto c = fixture.login("LimitsUser", 3, false, true);
    const auto before = fixture.hub.status();
    const auto offer = "ECTM " + a->sid + ' ' + b->sid + R"( ADCS/1.0 01515 LimitPrivate\sToken)";
    fixture.exchange(*a, std::vector<std::string>(64, offer),
        {{b.get(), {offer}}, {a.get(), {offer, R"(ISTA 100 Connection\srequest\srate\slimit\sexceeded FCECTM)"}}});
    fixture.broadcast(*a, "BINF " + a->sid + " SU");
    const auto reverse = "DRCM " + a->sid + ' ' + c->sid + R"( ADC/1.0 LimitPrivate\sToken)";
    fixture.exchange(*a, std::vector<std::string>(16, reverse), {});
    std::this_thread::sleep_for(1100ms);
    fixture.exchange(*a, {reverse}, {{c.get(), {reverse}}});
    const auto own = "DCTM " + b->sid + ' ' + c->sid + R"( ADC/1.0 1515 LimitPrivate\sToken)";
    fixture.exchange(*b, {own}, {{c.get(), {own}}});
    const auto after = fixture.hub.status();
    expect_chat_search_unchanged(before, after);
    excludes(after.dump(), "LimitPrivate");
    a->send("DRCM " + b->sid + ' ' + c->sid + " ADC/1.0 ForgedPrivate");
    expect_prefix(*a, "ISTA 240 ");
    expect_private_values_absent(fixture.hub.stop(), {"LimitPrivate", "ForgedPrivate", fixture.hub.secret});
}

void incoming_budget(const char* binary, const char* openssl, bool ipv6) {
    TransferPeers fixture(binary, openssl, "dc24h-incoming-limits", ipv6,
                          std::string(frame_budget) + "incoming_rate=1\nincoming_burst=1\n");
    const auto a = fixture.login("LimitsUser", 1, false, true);
    const auto b = fixture.login("LimitsUser", 2, true, true);
    const auto c = fixture.login("LimitsUser", 3, false, true);
    const auto offer = "DCTM " + a->sid + ' ' + b->sid + " ADC/1.0 1515 TargetPrivate";
    fixture.exchange(*a, {offer}, {{b.get(), {offer}}});
    const auto other = "ECTM " + c->sid + ' ' + b->sid + " ADCS/1.0 1515 TargetPrivate";
    fixture.exchange(*c, std::vector<std::string>(32, other),
        {{c.get(), {R"(ISTA 100 Connection\srequest\srate\slimit\sexceeded FCECTM)"}}});
    const auto own = "DCTM " + b->sid + ' ' + a->sid + " ADC/1.0 1515 TargetPrivate";
    fixture.exchange(*b, {own}, {{a.get(), {own}}});
    std::this_thread::sleep_for(1100ms);
    fixture.exchange(*c, {other}, {{b.get(), {other}}, {c.get(), {other}}});
    excludes(fixture.hub.stop(), "TargetPrivate");
}

void byte_budget(const char* binary, const char* openssl) {
    TransferPeers fixture(binary, openssl, "dc24h-transfer-bytes", false, std::string(frame_budget) +
        "request_rate=1000\nrequest_burst=1000\nrequest_byte_rate=1\nrequest_byte_burst=16384\n");
    const auto a = fixture.login("LimitsUser", 1, false, true);
    const auto b = fixture.login("LimitsUser", 2, true, true);
    const auto c = fixture.login("LimitsUser", 3, false, true);
    const auto offer = "DCTM " + a->sid + ' ' + b->sid + " ADC/1.0 1515 BytePrivate XX" + std::string(1800, 'x');
    fixture.exchange(*a, std::vector<std::string>(9, offer), {{b.get(), std::vector<std::string>(8, offer)},
        {a.get(), {R"(ISTA 100 Connection\srequest\srate\slimit\sexceeded FCDCTM)"}}});
    const auto small = "DCTM " + a->sid + ' ' + c->sid + " ADC/1.0 1515 BytePrivate";
    fixture.exchange(*a, {small}, {{c.get(), {small}}});
    fixture.hub.stop();
}

void invalid_limits(const char* binary) {
    const TestDirectory directory("dc24h-transfer-config");
    const auto ini = directory.path / "hub.ini";
    const auto reject = [&](std::string_view config) {
        write_private_file(ini, "[transfers]\n" + std::string(config));
        require(capture({binary, "--config", ini.string()}, 3s).status != 0, "Invalid transfer limit accepted");
    };
    for (const std::string prefix : {"request_", "incoming_"}) {
        for (const auto& [suffix, maximum] : std::array{std::pair{"rate", 1000000}, std::pair{"burst", 1000000},
                    std::pair{"byte_rate", 16777216}, std::pair{"byte_burst", 16777216}}) {
            const auto key = prefix + suffix + '=';
            for (const auto& invalid : Arguments{"0", "-1", "1.5", "on", std::to_string(maximum + 1), "999999999999999999999999"}) {
                reject(key + invalid + '\n');
            }
            reject(key + "32768\n" + key + "32768\n");
        }
    }
    reject("request_byte_burst=16383\n");
    write_private_file(ini, "[network]\nlisten=127.0.0.1:0\n[transfers]\nrequest_byte_burst=16383\n");
    const auto flood = capture({binary, "--config", ini.string(), "--check-config", "--language", "us"});
    flood.expect(2);
    contains(flood.err, "Invalid transfer anti-flood limits");
    excludes(flood.err, "Unexpected process error");
    write_private_file(ini, "[network]\nlisten=127.0.0.1:0\n[transfers]\nincoming_byte_burst=16383\n");
    const auto incoming = capture({binary, "--config", ini.string(), "--check-config", "--language", "pl"});
    incoming.expect(2);
    contains(incoming.err, "Niepoprawne limity anti-flood transferów");
    excludes(incoming.err, "Unexpected process error");
    excludes(incoming.err, "Nieoczekiwany błąd procesu");
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const auto* binary, const auto* openssl) {
        for (const bool ipv6 : {false, true}) {
            source_budget(binary, openssl, ipv6);
            incoming_budget(binary, openssl, ipv6);
        }
        byte_budget(binary, openssl);
        invalid_limits(binary);
    });
}
