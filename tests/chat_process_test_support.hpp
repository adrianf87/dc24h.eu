#pragma once

#include "adc_process_test_hub.hpp"

#include <iostream>

namespace chat_process_test {
using namespace process_test;

using Peers = std::array<std::unique_ptr<AdcPeer>, 3>;
inline constexpr auto high_chat_budget = "[chat]\nmax_messages_per_second=10000\nmessage_burst=10000\n"
                                         "max_bytes_per_second=16777216\nbyte_burst=16777216\n";

inline Peers login_peers(const AdcHub& hub, std::string_view nick_prefix, const std::array<bool, 3>& tls,
                         AdcLoginOptions options = {}) {
    Peers peers;
    for (unsigned index = 0; index < peers.size(); ++index) {
        auto& peer = peers[index];
        peer = hub.connect(tls[index]);
        const auto frames = peer->login(std::string(nick_prefix) + std::to_string(index), index + 1, options);
        if (!options.welcome) {
            require(frames.back().starts_with("BINF " + peer->sid + ' '), "Unexpected login terminator");
        }
        for (unsigned earlier = 0; earlier < index; ++earlier) {
            expect_prefix(*peers[earlier], "BINF " + peer->sid + ' ');
        }
    }
    return peers;
}

inline void expect_all(const Peers& peers, std::string_view wire,
                       std::source_location where = std::source_location::current()) {
    for (const auto& peer : peers) {
        expect_line(*peer, wire, where);
    }
}

inline int run(int argc, char** argv, auto test) {
    try {
        require(argc == 3, "Expected the hub and OpenSSL executables");
        ::signal(SIGPIPE, SIG_IGN);
        test(argv[1], argv[2]);
        return 0;
    } catch (const nlohmann::json::exception&) {
        std::cerr << "Invalid fixture status fields\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
    }
    return 1;
}

} // namespace chat_process_test
