#include "chat_process_test_support.hpp"

namespace {
using namespace chat_process_test;
constexpr std::string_view token = R"(ResultPrivateŻółw\sopaque)";

void result_routing(const char* binary, const char* openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-results", {
        .api = true,
        .log_connections = true,
        .log_chat = true,
        .extra_sections = "[security]\nmax_frames_per_second=10000\n",
    });
    auto peers = login_peers(hub, "ResultUser", {encrypted, !encrypted, encrypted});
    auto& seeker = peers[0];
    auto& responder = *peers[1];
    auto& other = *peers[2];
    const auto before = hub.status().at("chat");
    constexpr auto root = "LWPNACQDBZRYXW3VHJVCJ64QBZNGHOHHHZWCLNQ";
    const auto fields = std::string(R"(XXunknown XXagain FN/ResultPrivate/Żółw\s😀.txt SI00042 SL-0 TR)") + root;
    constexpr auto inactive = R"(ISTA 100 Search\sresult\stoken\sis\snot\sactive FCDRES)";

    const auto fence = [&] {
        const auto marker = "BSTA " + responder.sid + " 000 ResultFence";
        responder.send(marker);
        for (const auto& peer : peers) {
            if (peer) {
                expect_line(*peer, marker);
            }
        }
    };
    const auto search = [&](AdcPeer& owner) {
        const auto wire = "DSCH " + owner.sid + ' ' + responder.sid + " ANResultPrivate TO" + std::string(token);
        owner.send(wire);
        expect_line(responder, wire);
        fence();
    };
    const auto result = [&](AdcPeer& recipient, std::string_view body,
                            std::optional<std::string_view> value = token, std::string_view error = {}) {
        auto frame = "DRES " + responder.sid + ' ' + recipient.sid + ' ' + std::string(body);
        if (value) {
            frame += " TO";
            frame += *value;
        }
        // Preserve the split across the result's leading fields.
        responder.write(std::string_view(frame).substr(0, 13));
        responder.write(frame.substr(13) + '\n');
        expect_line(error.empty() ? recipient : responder, error.empty() ? std::string_view(frame) : error);
        fence();
    };

    search(*seeker);
    result(*seeker, fields);
    result(*seeker, fields);
    result(other, fields, token, inactive);
    search(other);
    result(other, fields);
    result(*seeker, fields);
    result(*seeker, fields, "WrongToken", inactive);
    result(other, fields, std::nullopt);
    result(*seeker, "FN/ResultPrivate/ SI0 SL0");
    result(*seeker, "FNfile SI0", token, R"(ISTA 100 Invalid\ssearch\sresult FCDRES)");
    result(responder, fields, std::nullopt);

    const auto old_sid = seeker->sid;
    seeker.reset();
    for (auto* peer : {&responder, &other}) {
        expect_line(*peer, "IQUI " + old_sid);
    }
    responder.send("DRES " + responder.sid + ' ' + old_sid + ' ' + fields + " TO" + std::string(token));
    expect_line(responder, R"(ISTA 140 Search\sresult\srecipient\sunavailable FCDRES)");
    fence();

    seeker = hub.connect(encrypted);
    seeker->login("ResultUser0", 1);
    for (auto* peer : {&responder, &other}) {
        expect_prefix(*peer, "BINF " + seeker->sid + ' ');
    }
    result(*seeker, fields, token, inactive);
    search(*seeker);
    result(*seeker, fields);
    require(hub.status().at("chat") == before, "Result routing changed chat counters");

    auto waiting = hub.connect();
    waiting->handshake();
    waiting->send("DRES " + waiting->sid + ' ' + seeker->sid + " FNfile SIbad");
    require(waiting->drain_until_closed().starts_with("ISTA 244 "), "Expected login prerequisite");
    responder.send("DRES " + other.sid + ' ' + seeker->sid + " FNfile SIbad");
    require(responder.drain_until_closed().starts_with("ISTA 240 "), "Expected source SID rejection");
    for (auto* peer : {seeker.get(), &other}) {
        expect_line(*peer, "IQUI " + responder.sid);
    }
    expect_private_values_absent(hub.status().dump(), {"ResultPrivate", root, hub.secret});
    expect_private_values_absent(hub.stop(), {"ResultPrivate", root, hub.secret});
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const char* binary, const char* openssl) {
        for (const bool encrypted : {false, true}) {
            result_routing(binary, openssl, encrypted);
        }
    });
}
