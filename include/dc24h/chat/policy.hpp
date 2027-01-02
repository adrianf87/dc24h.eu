#pragma once

#include "dc24h/chat/anti_flood.hpp"
#include "dc24h/text/public_text.hpp"

#include <array>
#include <optional>

namespace dc24h::chat {
enum class Scope { public_chat, private_chat };
enum class PolicyError { text_limit, disabled };
enum class SlowMode { off, observe, enforce };
inline constexpr std::array<std::string_view, 3> slow_mode_names{"off", "observe", "enforce"};
inline constexpr unsigned max_slow_mode_seconds = 300;

struct Policy {
    std::size_t max_text_bytes{text::max_chat_text_bytes};
    bool public_enabled{true};
    bool private_enabled{true};
    bool actions_enabled{true};
    SlowMode guest_slow_mode{SlowMode::off};
    std::chrono::seconds guest_slow_mode_interval{5};

    friend bool operator==(const Policy&, const Policy&) = default;
    [[nodiscard]] std::optional<PolicyError> check(Scope scope, std::size_t decoded_bytes, bool action) const noexcept;
};

// Published with the reactor's counters. Welcome and MOTD are presence flags.
struct EffectiveSettings {
    Policy policy;
    std::optional<FloodLimits> anti_flood{};
    bool welcome_enabled{};
    bool motd_enabled{};
};

void validate_policy(const Policy& policy);
} // namespace dc24h::chat
