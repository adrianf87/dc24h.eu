#include "user_process_test_support.hpp"

#include <sstream>

namespace {
using namespace process_test;
using Roster = std::map<std::string, std::map<std::string, std::string>>;

void apply_frame(Roster& view, const std::string& frame) {
    std::istringstream input(frame);
    std::string cmd, sid;
    input >> cmd >> sid;
    if (cmd == "IQUI") {
        view.erase(sid);
    } else if (cmd == "BINF") {
        auto& user = view[sid];
        for (std::string field; input >> field;) {
            require(field.size() >= 2, "Malformed ADC roster field");
            if (field.size() == 2) {
                user.erase(field);
            } else {
                user[field.substr(0, 2)] = field.substr(2);
            }
        }
    }
}

Roster roster(const std::vector<std::string>& frames) {
    Roster result;
    for (const auto& frame : frames) {
        apply_frame(result, frame);
    }
    return result;
}

void check_rosters(const char* binary, const char* openssl, bool encrypted) {
    AdcHub hub(binary, openssl, "dc24h-user-list", {.log_connections = true});
    const auto watcher = hub.connect(encrypted);
    auto watcher_view = roster(watcher->login("Watcher", 1));
    const auto first = hub.connect(!encrypted);
    auto second = hub.connect(encrypted);
    first->handshake();
    second->handshake();
    first->send(first->identity("Żółw", adc_identity(2)));
    second->send(second->identity("Second", adc_identity(3)));
    auto first_view = roster(first->read_roster());
    first->read_welcome("Żółw");
    auto second_view = roster(second->read_roster());
    second->read_welcome("Second");
    for (int count = 0; count < 2; ++count) {
        apply_frame(watcher_view, watcher->line());
    }

    const auto fence = "BINF " + watcher->sid + " DEFirstFence";
    watcher->send(fence);
    const std::array peers{std::pair{watcher.get(), &watcher_view}, std::pair{first.get(), &first_view},
                           std::pair{second.get(), &second_view}};
    for (const auto& [peer, view] : peers) {
        bool reached = false;
        for (int frame = 0; frame < 20 && !reached; ++frame) {
            const auto line = peer->line();
            apply_frame(*view, line);
            reached = line == fence;
        }
        require(reached, "User list synchronization fence not reached");
    }
    require(watcher_view == first_view && first_view == second_view, "Rosters differ after concurrent identities");
    require(watcher_view.size() == 4 && watcher_view.contains(watcher->sid) && watcher_view.contains(first->sid) &&
            watcher_view.contains(second->sid) && watcher_view.at(watcher->bot_sid()).at("NI") == "dc24h.eu",
            "Unexpected public roster members");
    first->send("BINF " + first->sid + " NIŁoś DE");
    for (const auto& [peer, view] : peers) {
        const auto line = peer->line();
        contains(line, " NIŁoś");
        apply_frame(*view, line);
    }
    const auto newcomer = hub.connect(!encrypted);
    auto newcomer_view = roster(newcomer->login("Newcomer", 4));
    require(newcomer_view.at(first->sid).at("NI") == "Łoś" && !newcomer_view.at(first->sid).contains("DE"),
            "Newcomer did not receive the updated public user");
    for (const auto& [peer, view] : peers) {
        apply_frame(*view, peer->line());
    }
    require(newcomer_view == watcher_view, "Newcomer's initial roster differed");
    const auto old_sid = second->sid;
    second.reset();
    const std::array remaining{peers[0], peers[1], std::pair{newcomer.get(), &newcomer_view}};
    for (const auto& [peer, view] : remaining) {
        const auto line = peer->line();
        require(line == "IQUI " + old_sid, "Departure did not remove the old SID");
        apply_frame(*view, line);
    }
    const auto fresh = hub.connect(encrypted);
    const auto fresh_view = roster(fresh->login("Second", 3));
    require(fresh->sid != old_sid && !fresh_view.contains(old_sid), "Old SID survived a user reconnect");
    for (const auto& [peer, view] : remaining) {
        apply_frame(*view, peer->line());
        require(*view == fresh_view, "Public rosters did not converge after reconnection");
    }
    const auto identity = adc_identity(3);
    require(std::ranges::count_if(fresh_view, [&](const auto& record) {
        const auto cid = record.second.find("ID");
        return cid != record.second.end() && cid->second == identity.cid;
    }) == 1, "Reconnected CID is missing or duplicated");
    const auto log = hub.stop();
    require(count_text(log, "event=login_ready") == 5, "Unexpected public roster login count");
    expect_private_values_absent(log, {"FirstFence", identity.pid, "Łoś"});
}
} // namespace

int main(int argc, char** argv) {
    return chat_process_test::run(argc, argv, [](const auto* binary, const auto* openssl) {
        for (const bool encrypted : {false, true}) {
            check_rosters(binary, openssl, encrypted);
        }
    });
}
