#pragma once

#include "chat_process_test_support.hpp"
#include "process_test_command.hpp"

#include <algorithm>
#include <map>
#include <set>

namespace transfer_process_test {
using namespace process_test;

using Audience = std::map<const AdcPeer*, std::vector<std::string>>;

class TransferPeers {
public:
    TransferPeers(const char* binary, const char* openssl, std::string_view prefix, bool ipv6,
                  std::string sections = {})
        : hub(binary, openssl, prefix, {.ipv6 = ipv6, .api = true, .log_connections = true,
              .log_chat = true, .extra_sections = std::move(sections)}),
          family(ipv6 ? '6' : '4'), ipv6_(ipv6) {}

    std::unique_ptr<AdcPeer> login(std::string_view prefix, unsigned seed, bool encrypted, bool active = false) {
        auto peer = hub.connect(encrypted);
        peer->handshake(true);
        const auto nick = std::string(prefix) + std::to_string(seed);
        auto identity = peer->identity(nick, adc_identity(seed), ipv6_);
        if (active) {
            identity += std::string(" SUTCP") + family;
        }
        peer->send(identity);
        peer->read_roster();
        peer->read_welcome(nick);
        for (auto* existing : peers) {
            expect_prefix(*existing, "BINF " + peer->sid + ' ');
        }
        peers.push_back(peer.get());
        return peer;
    }

    void remove(AdcPeer& departed) {
        std::erase(peers, &departed);
    }

    void broadcast(AdcPeer& origin, const std::string& line) const {
        origin.send(line);
        for (auto* peer : peers) {
            expect_line(*peer, line);
        }
    }

    void quit(std::string_view sid) const {
        for (auto* peer : peers) {
            expect_line(*peer, "IQUI " + std::string(sid));
        }
    }

    void exchange(AdcPeer& origin, const std::vector<std::string>& frames, const Audience& audience) {
        const auto marker = fence(origin);
        std::string wire;
        for (const auto& frame : frames) {
            wire += frame + '\n';
        }
        wire += marker + '\n';
        origin.write(wire.substr(0, 3));
        origin.write(wire.substr(3));
        for (auto* peer : peers) {
            std::vector<std::string> received;
            for (auto line = peer->line(); line != marker; line = peer->line()) {
                received.push_back(std::move(line));
            }
            require(received == expected(peer, audience), "Unexpected transfer audience or order for " + peer->sid);
        }
    }

    void wave(std::initializer_list<std::pair<AdcPeer*, std::string>> requests, const Audience& audience) {
        std::set<std::string> fences;
        for (const auto& [origin, frame] : requests) {
            auto marker = fence(*origin);
            origin->write(frame.substr(0, 3));
            origin->write(frame.substr(3) + '\n' + marker + '\n');
            fences.insert(std::move(marker));
        }
        for (auto* peer : peers) {
            std::set<std::string> seen;
            std::vector<std::string> frames;
            while (seen != fences) {
                auto line = peer->line();
                if (fences.contains(line)) {
                    seen.insert(std::move(line));
                } else {
                    frames.push_back(std::move(line));
                }
            }
            const auto& wanted = expected(peer, audience);
            require(std::is_permutation(frames.begin(), frames.end(), wanted.begin(), wanted.end()),
                    "Unexpected transfer token audience for " + peer->sid);
        }
    }

    AdcHub hub;
    const char family;
    std::vector<AdcPeer*> peers;

private:
    std::string fence(const AdcPeer& origin) {
        return "BSTA " + origin.sid + " 000 TransferFence" + std::to_string(++sequence_);
    }

    static const std::vector<std::string>& expected(const AdcPeer* peer, const Audience& audience) {
        static const std::vector<std::string> none;
        const auto found = audience.find(peer);
        return found == audience.end() ? none : found->second;
    }

    const bool ipv6_;
    unsigned sequence_ = 0;
};

inline void expect_chat_search_unchanged(const nlohmann::json& before, const nlohmann::json& after) {
    require(before.at("chat") == after.at("chat") && before.at("search") == after.at("search"),
            "Transfer changed unrelated chat or search counters");
}
} // namespace transfer_process_test
