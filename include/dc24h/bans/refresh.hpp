#pragma once

#include "dc24h/bans/repository.hpp"

namespace dc24h::bans {

struct RefreshResult {
    bool reachable{};
    std::shared_ptr<const Directory> directory;
    // Unset when a concurrent moderation operation holds the workflow lock.
    std::optional<bool> scheduler_succeeded{false};
};

// Runs on the policy worker. A scheduler error can leave the active directory readable.
[[nodiscard]] RefreshResult refresh(const database::Options& options);

} // namespace dc24h::bans
