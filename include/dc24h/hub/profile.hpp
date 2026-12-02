#pragma once

#include "dc24h/text/public_text.hpp"

#include <cstddef>
#include <string>
#include <string_view>

namespace dc24h::hub {
inline constexpr std::string_view default_description = "Direct Connect hub";
inline constexpr std::size_t max_field_bytes = 256;

struct Profile {
    std::string name{text::default_hub_name};
    std::string description{default_description};
    std::string topic;

    [[nodiscard]] bool operator==(const Profile&) const = default;
};

inline bool valid_profile(const Profile& profile) {
    return text::valid_hub_name(profile.name) &&
        profile.description.size() <= max_field_bytes && text::valid_public_text(profile.description) &&
        profile.topic.size() <= max_field_bytes && text::valid_public_text(profile.topic);
}
}
