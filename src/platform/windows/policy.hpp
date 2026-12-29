#pragma once

#include "hub.hpp"

namespace dc24h::windows {
// Only complete, immutable snapshots cross from Connector/C to the IOCP owner.
class PolicyUpdates {
    std::mutex mutex;
    std::shared_ptr<const bans::Directory> bans;
    std::optional<std::shared_ptr<const adc::AuthenticationSource>> accounts;
    bans::RefreshStatistics telemetry;
    bool database_reachable{true};
    std::jthread ban_worker, account_worker;
public:
    struct Snapshot {
        bans::RefreshStatistics bans;
        bool database_reachable;
    };
    PolicyUpdates(const Settings& settings, logging::Logger& logger);
    [[nodiscard]] Snapshot apply(adc::LoginHub& hub);
};
} // namespace dc24h::windows
