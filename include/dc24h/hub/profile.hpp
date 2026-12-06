#pragma once

#include "dc24h/text/public_text.hpp"
#include "dc24h/users/limits.hpp"
#include "dc24h/users/user.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace dc24h::hub {
inline constexpr std::string_view default_description = "Direct Connect hub";
inline constexpr std::string_view default_bot_description = "Hub command bot";
inline constexpr std::size_t max_field_bytes = 256;
inline constexpr char send_user_info_key[] = "send_user_info";

[[nodiscard]] inline std::optional<bool> parse_send_user_info(std::string_view value) noexcept {
    if (value == "0") { return false; }
    if (value == "1") { return true; }
    return std::nullopt;
}

struct Profile {
    std::string name{text::default_hub_name};
    std::string description{default_description};
    std::string topic;
    std::string bot_nickname{text::default_hub_name};
    std::string bot_description{default_bot_description};
    users::ShareLimits share_limits{};
    std::optional<users::UserCapacity> user_capacity{};
    bool default_send_user_info{};
    std::optional<bool> saved_send_user_info{};

    [[nodiscard]] bool send_user_info() const noexcept { return saved_send_user_info.value_or(default_send_user_info); }
    [[nodiscard]] bool operator==(const Profile&) const = default;
};

inline bool valid_profile(const Profile& profile) {
    return text::valid_hub_name(profile.name) &&
        profile.description.size() <= max_field_bytes && text::valid_public_text(profile.description) &&
        profile.topic.size() <= max_field_bytes && text::valid_public_text(profile.topic) &&
        !profile.bot_nickname.empty() && profile.bot_nickname.size() <= users::max_nickname_bytes &&
        text::valid_public_text(profile.bot_nickname, true) &&
        profile.bot_description.size() <= max_field_bytes && text::valid_public_text(profile.bot_description) &&
        profile.share_limits.valid() && (!profile.user_capacity || profile.user_capacity->valid());
}
}
