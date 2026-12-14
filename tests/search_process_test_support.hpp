#pragma once

#include "chat_process_test_support.hpp"

namespace search_process_test {
using namespace process_test;

inline constexpr auto high_frame_budget = "[security]\nmax_frames_per_second=10000\n";
inline const std::string tth(39, 'A');

inline AdcHubOptions options(std::string sections = {}) {
    return {.api = true, .log_connections = true, .log_chat = true, .extra_sections = std::move(sections)};
}

inline void login(AdcPeer& peer, const std::string& nick, unsigned seed,
                  std::initializer_list<AdcPeer*> present, bool ipv6 = false) {
    peer.login(nick, seed, {.ipv6 = ipv6});
    for (auto* existing : present) {
        expect_prefix(*existing, "BINF " + peer.sid + ' ');
    }
}

inline void expect_all(std::initializer_list<AdcPeer*> peers, std::string_view wire,
                       std::source_location where = std::source_location::current()) {
    for (auto* peer : peers) {
        expect_line(*peer, wire, where);
    }
}

inline void fence(AdcPeer& source, std::string_view marker, std::initializer_list<AdcPeer*> peers) {
    const auto frame = "BSTA " + source.sid + " 000 " + std::string(marker);
    source.send(frame);
    expect_all(peers, frame);
}

inline void expect_closed_with(AdcPeer& peer, std::string_view prefix,
                               std::source_location where = std::source_location::current()) {
    require(peer.drain_until_closed().starts_with(prefix), "Unexpected ADC disconnect status", where);
}

inline void expect_private(AdcHub& hub, std::initializer_list<std::string_view> values) {
    const auto snapshot = hub.status().dump();
    expect_private_values_absent(snapshot, values);
    expect_private_values_absent(snapshot, {hub.secret});
    const auto log = hub.stop();
    expect_private_values_absent(log, values);
    expect_private_values_absent(log, {hub.secret});
}

inline int run(int argc, char** argv, auto test) {
    return chat_process_test::run(argc, argv, [&](const char* binary, const char* openssl) {
        for (const bool encrypted : {false, true}) {
            test(binary, openssl, encrypted);
        }
    });
}
} // namespace search_process_test
