#pragma once

#include "dc24h/adc/authentication.hpp"
#include "dc24h/adc/output_limits.hpp"
#include "dc24h/adc/user_location.hpp"
#include "dc24h/admin/live_hub_commands.hpp"
#include "dc24h/admin/live_moderation.hpp"
#include "dc24h/bans/bans.hpp"
#include "dc24h/chat/anti_flood.hpp"
#include "dc24h/chat/policy.hpp"
#include "dc24h/chat/settings.hpp"
#include "dc24h/hub/profile.hpp"
#include "dc24h/hublist/settings.hpp"
#include "dc24h/search/security.hpp"
#include "dc24h/security/authentication_limits.hpp"
#include "dc24h/security/roles.hpp"
#include "dc24h/transfers/security.hpp"
#include "dc24h/users/limits.hpp"

#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace dc24h::adc {
struct LoginLimits {
    std::size_t connections{1024};
    std::size_t output_per_client{default_client_output_bytes};
    std::size_t output_total{16 * 1024 * 1024};
    users::Limits users{};
    // Transport policy: Network always supplies its validated chat limits.
    // Trusted in-process callers may omit them, as with IP/frame admission.
    std::optional<chat::FloodLimits> anti_flood{};
    chat::Policy chat{};
    std::optional<std::string> welcome_text{std::string(chat::default_welcome_message)};
    std::optional<std::string> motd_text{};
    hub::Profile hub_profile{};
    search::SecuritySettings search{};
    transfers::SecuritySettings transfers{};
    std::shared_ptr<const AuthenticationSource> authentication{};
    security::AuthenticationLimits authentication_limits{};
    security::RolePolicy roles{};
    std::shared_ptr<const bans::Directory> bans{};
    std::shared_ptr<admin::LiveModeration> moderation{};
    std::shared_ptr<const hublist::Settings> hublist{};
    std::shared_ptr<admin::LiveHubCommands> hub_commands{};
    bool command_bot{};
    std::function<UserLocation(const std::string&)> locate_user{};
};
} // namespace dc24h::adc
