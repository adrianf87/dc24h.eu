#pragma once

#include "hub.hpp"
#include "dc24h/admin/live_hub_commands.hpp"

namespace dc24h::windows {

struct OwnerCommandUpdates {
    std::shared_ptr<const network::LiveSettings> preferences;
    std::optional<RestartRequest> restart;
};

std::jthread start_owner_commands(const Settings& settings, const std::shared_ptr<admin::LiveHubCommands>& commands,
    const ReadSettings& read_settings, OwnerCommandUpdates& updates, logging::Logger& logger, std::stop_token stop);

} // namespace dc24h::windows
