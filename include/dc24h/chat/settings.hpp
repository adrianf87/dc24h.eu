#pragma once

#include "dc24h/chat/policy.hpp"
#include "dc24h/version.hpp"

#include <string>
#include <string_view>

namespace dc24h::chat {
inline constexpr std::string_view default_welcome_message = dc24h::welcome_message;
inline constexpr std::size_t max_welcome_bytes = 4096;
struct Settings {
    FloodLimits flood{};
    Policy policy{};
    bool welcome_enabled{true};
    std::string welcome_message{default_welcome_message};
    std::string motd;
};
// Settings are checked before listeners start. Live updates also check policy and text.
void validate_welcome(std::string_view message, bool enabled = true);
void validate_settings(const Settings& settings);
} // namespace dc24h::chat
