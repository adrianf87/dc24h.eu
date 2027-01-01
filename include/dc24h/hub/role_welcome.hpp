#pragma once

#include "dc24h/accounts/account.hpp"
#include "dc24h/chat/settings.hpp"

#include <array>
#include <cstddef>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace dc24h::hub {
inline constexpr std::string_view role_welcome_key_prefix = "welcome.";
// A write carries both the new value and the reviewed value in the bounded form.
inline constexpr std::size_t max_role_welcome_bytes = 1024;
using RoleWelcomes = std::array<std::optional<std::string>, accounts::role_catalog.size()>;

[[nodiscard]] inline bool valid_role_welcome(std::string_view message) {
    if (message.size() > max_role_welcome_bytes || message.find('\n') != std::string_view::npos) { return false; }
    try {
        chat::validate_welcome(message);
    } catch (const std::invalid_argument&) {
        return false;
    }
    return true;
}

[[nodiscard]] inline bool valid_role_welcomes(const RoleWelcomes& welcomes) {
    for (const auto& message : welcomes) {
        if (message && !valid_role_welcome(*message)) { return false; }
    }
    return true;
}
}
