#pragma once

#include "hub.hpp"
#include "dc24h/api/server.hpp"

namespace dc24h::windows {
// Only complete, immutable snapshots cross from Connector/C to the IOCP owner.
class PolicyUpdates {
    std::mutex mutex;
    std::shared_ptr<const bans::Directory> bans;
    std::optional<std::shared_ptr<const adc::AuthenticationSource>> accounts;
    bans::RefreshStatistics telemetry;
    std::optional<api::DatabaseObservation> database_observation;
    api::PolicyRefreshObservation account_refresh;
    std::jthread ban_worker, account_worker;
public:
    struct Snapshot {
        bans::RefreshStatistics bans;
        std::optional<api::DatabaseObservation> database_observation;
        api::PolicyRefreshObservation account_refresh;
    };
    PolicyUpdates(const Settings& settings, logging::Logger& logger);
    [[nodiscard]] Snapshot apply(adc::LoginHub& hub);
};
} // namespace dc24h::windows
