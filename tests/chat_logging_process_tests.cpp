#include "chat_process_test_support.hpp"

#include <thread>

namespace {
using namespace chat_process_test;
using Json = nlohmann::json;

constexpr std::array fields{"received", "public_dispatches", "private_dispatches", "rejected",
                            "flood_limited", "errors", "queued", "unavailable", "refused"};

AdcHubOptions options(std::string_view policy, std::optional<bool> override_logging = {}) {
    return {.api = true, .log_chat = override_logging,
        .extra_sections = std::string("[security]\nmax_frames_per_second=10000\n[logging]\nchat=on\n[chat]\n") +
                          std::string(policy)};
}

Json wait_for_statistics(const AdcHub& hub, const Json& expected) {
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    do {
        const auto stats = hub.status().at("chat");
        bool matched = true;
        for (auto field = expected.begin(); field != expected.end(); ++field) {
            matched = matched && stats.at(field.key()) == field.value();
        }
        if (matched) {
            require(stats.size() == fields.size() + 2 && stats.at("slow_mode_observed") == "0" &&
                stats.at("slow_mode_limited") == "0", "Unexpected chat statistics fields or slow-mode totals");
            for (const auto field : fields) {
                require(stats.at(field).is_number_unsigned(), "Invalid chat statistic");
            }
            unsigned outcomes = 0;
            for (std::size_t i = 1; i < 6; ++i) {
                outcomes += stats.at(fields[i]).get<unsigned>();
            }
            require(stats.at("received") == outcomes, "Chat outcome counters do not sum to received");
            return stats;
        }
        std::this_thread::sleep_for(10ms);
    } while (std::chrono::steady_clock::now() < deadline);
    throw std::runtime_error("Expected chat counters did not settle");
}

std::size_t event_count(std::string_view log, std::string_view event) {
    std::size_t count = 0;
    for (auto offset = log.find(event); offset != log.npos; offset = log.find(event, offset + event.size())) {
        ++count;
    }
    return count;
}

void counts_and_privacy(const std::string& binary, const std::string& openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-chat-log", options("max_text_bytes=64\n"));
    const auto peers = login_peers(hub, "LogSecretNick", {encrypted, !encrypted, !encrypted});
    const auto& [source, target, observer] = peers;
    const auto initial = wait_for_statistics(hub, {{"received", 0}});
    for (const auto field : fields) {
        require(initial.at(field) == 0, "Expected an empty chat counter");
    }
    for (const std::string_view kind : {"BMSG", "DMSG", "EMSG"}) {
        const bool broadcast = kind == "BMSG";
        const auto frame = std::string(kind) + ' ' + source->sid + (broadcast ? "" : " " + target->sid) +
                           R"( LogSecretText\nFAKE_LOG\sPMZZZZ)" + (broadcast ? "" : " PM" + source->sid) + " ME1";
        source->send(frame);
        expect_line(*target, frame);
        if (kind != "DMSG") {
            expect_line(*source, frame);
        }
        if (broadcast) {
            expect_line(*observer, frame);
        }
    }
    source->send("EMSG " + source->sid + ' ' + source->sid + " LogSecretSelf PM" + source->sid);
    expect_prefix(*source, "EMSG ");
    source->send("DMSG " + source->sid + " ZZZZ LogSecretMissing");
    expect_prefix(*source, "ISTA 140 ");
    source->send("BMSG " + source->sid + " LogSecretLogSecretLogSecretLogSecretLogSecretLogSecretLogSecretLogSecret");
    expect_prefix(*source, "ISTA 100 ");

    const auto fence = "BINF " + source->sid + " DELogSecretFence";
    source->send(fence);
    expect_all(peers, fence);
    wait_for_statistics(hub, {{"received", 6}, {"public_dispatches", 1}, {"private_dispatches", 3},
                             {"rejected", 2}, {"queued", 7}, {"flood_limited", 0}, {"errors", 0},
                             {"unavailable", 0}, {"refused", 0}});
    source->send("BMSG " + observer->sid + " LogSecretForged");
    require(source->drain_until_closed().starts_with("ISTA 240 "), "Missing invalid SID response");
    expect_line(*target, "IQUI " + source->sid);
    expect_line(*observer, "IQUI " + source->sid);
    wait_for_statistics(hub, {{"received", 7}, {"rejected", 3}});
    expect_private_values_absent(hub.status().dump(), {"LogSecret"});
    const auto logs = hub.stop();
    require(event_count(logs, "Chat event=public_dispatch") == 1, "Incorrect public dispatch log count");
    require(event_count(logs, "Chat event=private_dispatch") == 3, "Incorrect private dispatch log count");
    require(event_count(logs, "Chat event=rejected") == 3, "Incorrect rejection log count");
    expect_private_values_absent(logs, {"LogSecret", "FAKE_LOG", hub.secret, source->sid, target->sid, observer->sid});
}

void flood_logging(const std::string& binary, const std::string& openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-chat-log", options("max_messages_per_second=1\nmessage_burst=1\n"));
    const auto peers = login_peers(hub, "LogSecretNick", {encrypted, !encrypted, !encrypted});
    const auto& [source, target, observer] = peers;
    const auto frame = "DMSG " + source->sid + ' ' + target->sid + " LogSecretFlood PM" + source->sid;
    std::string burst;
    for (unsigned i = 0; i < 100; ++i) {
        burst += frame + '\n';
    }
    source->write(burst + "HMSG Fence\n");
    expect_line(*target, frame);
    expect_prefix(*source, "ISTA 100 ");
    expect_prefix(*source, "ISTA 125 ");
    wait_for_statistics(hub, {{"received", 100}, {"private_dispatches", 1}, {"flood_limited", 99}, {"queued", 1},
                             {"rejected", 0}});
    const auto logs = hub.stop();
    require(event_count(logs, "Chat event=") == 32, "Incorrect bounded log count");
    require(logs.find("Chat log events suppressed=68") != logs.npos, "Incorrect suppressed log count");
    expect_private_values_absent(logs, {"LogSecret"});
}

void logging_override(const std::string& binary, const std::string& openssl) {
    AdcHub hub(binary, openssl, "dc24h-chat-log", options("", false));
    const auto peers = login_peers(hub, "LogSecretNick", {false, true, true});
    const auto frame = "BMSG " + peers[0]->sid + " LogSecretOff";
    peers[0]->send(frame);
    expect_all(peers, frame);
    wait_for_statistics(hub, {{"received", 1}, {"public_dispatches", 1}, {"queued", 3}});
    expect_private_values_absent(hub.stop(), {"Chat event=", "LogSecret"});
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const auto& binary, const auto& openssl) {
        for (const bool encrypted : {false, true}) {
            counts_and_privacy(binary, openssl, encrypted);
            flood_logging(binary, openssl, encrypted);
        }
        logging_override(binary, openssl);
    });
}
