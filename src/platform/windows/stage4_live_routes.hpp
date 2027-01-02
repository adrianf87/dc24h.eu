#pragma once

#include "dc24h/api/server.hpp"

#include <algorithm>
#include <array>
#include <optional>

namespace dc24h::windows {

enum class Stage4LiveRoute { profile, hublist, kick };
inline constexpr std::string_view stage4_kick_path = "/api/v1/stage4/hub/kick";

inline std::optional<Stage4LiveRoute> classify_stage4_live_route(std::string_view path) noexcept {
    constexpr std::array profiles{api::stage4_hub_name_path, api::stage4_hub_profile_path, api::stage4_hub_language_path,
        api::stage4_hub_welcome_path, api::stage4_hub_messages_path, api::stage4_hub_share_limits_path, api::stage4_hub_user_limits_path};
    constexpr std::array hublists{api::stage4_hublist_path, api::stage4_hublist_status_path,
        api::stage4_hublist_entry_path, api::stage4_hublist_limit_path};
    if (std::ranges::find(profiles, path) != profiles.end()) { return Stage4LiveRoute::profile; }
    if (std::ranges::find(hublists, path) != hublists.end()) { return Stage4LiveRoute::hublist; }
    if (path == stage4_kick_path) { return Stage4LiveRoute::kick; }
    return {};
}

inline bool stage4_live_route(std::string_view path) noexcept { return classify_stage4_live_route(path).has_value(); }

} // namespace dc24h::windows
