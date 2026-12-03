#pragma once

#include "dc24h/text/public_text.hpp"
#include "dc24h/users/limits.hpp"
#include "dc24h/users/user.hpp"

#include <cstddef>
#include <string>
#include <string_view>

namespace dc24h::hub {
inline constexpr std::string_view default_description = "Direct Connect hub";
inline constexpr std::string_view default_bot_description = "Hub command bot";
inline constexpr std::size_t max_field_bytes = 256;

struct Profile {
    std::string name{text::default_hub_name};
    std::string description{default_description};
    std::string topic;
    std::string bot_nickname{text::default_hub_name};
    std::string bot_description{default_bot_description};
    users::ShareLimits share_limits{};
    std::optional<users::UserCapacity> user_capacity{};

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
