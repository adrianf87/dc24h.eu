#pragma once

#include "hub.hpp"

namespace dc24h::windows {
// Only complete, immutable snapshots cross from Connector/C to the IOCP owner.
class PolicyUpdates {
    std::mutex mutex;
    std::shared_ptr<const bans::Directory> bans;
    std::optional<std::shared_ptr<const adc::AuthenticationSource>> accounts;
    bans::RefreshStatistics telemetry;
    std::jthread worker;
public:
    explicit PolicyUpdates(const Settings& settings);
    [[nodiscard]] bans::RefreshStatistics apply(adc::LoginHub& hub);
};
} // namespace dc24h::windows
