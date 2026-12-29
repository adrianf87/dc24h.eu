#pragma once

#include "dc24h/admin/live_moderation.hpp"
#include "dc24h/database/database.hpp"
#include "dc24h/security/roles.hpp"

#include <functional>
#include <thread>

namespace dc24h::admin {
[[nodiscard]] std::jthread start_moderation(database::Options options, std::shared_ptr<LiveModeration> moderation,
    security::RolePolicy roles, std::function<void(std::string_view)> warning);
} // namespace dc24h::admin
