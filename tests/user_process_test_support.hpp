#pragma once

#include "chat_process_test_support.hpp"
#include "process_test_command.hpp"

#include <algorithm>
#include <map>
#include <regex>

namespace process_test {

inline void expect_quit(AdcPeer& peer, std::string_view sid) {
    const auto command = "IQUI " + std::string(sid);
    const auto line = peer.line();
    require(line == command || line.starts_with(command + ' '), "Unexpected ADC departure frame");
}

struct ConnectionEvents {
    explicit ConnectionEvents(const std::string& log) {
        const std::regex record(R"(Connection id=([0-9]+) transport=(ADC|ADCS) event=([a-z_]+))");
        for (auto event = std::sregex_iterator(log.begin(), log.end(), record);
             event != std::sregex_iterator(); ++event) {
            const auto id = std::stoull((*event)[1].str());
            const auto name = (*event)[3].str();
            if (name == "accepted") {
                accepted.push_back(id);
            }
            by_id[id].push_back(name);
        }
    }

    void expect_one_departure_per_connection(std::size_t count) const {
        require(accepted.size() == count && by_id.size() == count, "Unexpected accepted connection count");
        for (const auto& [id, events] : by_id) {
            require(std::ranges::count(events, "accepted") == 1, "Connection was not accepted exactly once");
            require(std::ranges::count_if(events, [](const auto& name) {
                return name != "accepted" && name != "tls_ready" && name != "login_ready";
            }) == 1, "Connection has multiple terminal events: " + std::to_string(id));
        }
    }

    std::vector<unsigned long long> accepted;
    std::map<unsigned long long, Arguments> by_id;
};

} // namespace process_test
