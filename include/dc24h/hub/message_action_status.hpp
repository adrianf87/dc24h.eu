#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace dc24h::hub {

enum class MessageActionTrigger { manual, login, help, topic_change, timer, timer_requested };
enum class MessageDeliveryFailure { missing_source, invalid_message, chat_policy, output_rejected };

inline constexpr std::array<std::string_view, 4> message_delivery_failure_keys{
    "missing_source", "invalid_message", "chat_policy", "output_rejected"
};

[[nodiscard]] inline constexpr std::string_view message_trigger_key(MessageActionTrigger trigger) noexcept {
    switch (trigger) {
    case MessageActionTrigger::manual: return "manual";
    case MessageActionTrigger::login: return "login";
    case MessageActionTrigger::help: return "help";
    case MessageActionTrigger::topic_change: return "topic_change";
    case MessageActionTrigger::timer: return "timer";
    case MessageActionTrigger::timer_requested: return "timer_requested";
    }
    return {};
}

struct MessageActionRun {
    MessageActionTrigger trigger;
    std::chrono::steady_clock::time_point at;
    std::size_t eligible{}, queued{};
    std::array<std::size_t, message_delivery_failure_keys.size()> failures{};
    bool completed{};
};

struct MessageActionAudience {
    std::size_t eligible{}, muted{};
};

struct MessageActionStatus {
    std::optional<std::chrono::seconds> next_run, cooldown;
    std::optional<MessageActionRun> last_run;
    std::optional<MessageActionAudience> audience;
    std::uint64_t executions{}, queued_deliveries{};
};

} // namespace dc24h::hub
