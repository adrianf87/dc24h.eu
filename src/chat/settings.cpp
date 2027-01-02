#include "dc24h/chat/settings.hpp"
#include "dc24h/text/configuration_text.hpp"

#include <stdexcept>

namespace dc24h::chat {
std::optional<PolicyError> Policy::check(Scope scope, std::size_t decoded_bytes, bool action) const noexcept {
    if (decoded_bytes > max_text_bytes) { return PolicyError::text_limit; }
    const bool enabled = scope == Scope::public_chat ? public_enabled : private_enabled;
    if (!enabled || (action && !actions_enabled)) { return PolicyError::disabled; }
    return std::nullopt;
}

void validate_policy(const Policy& policy) {
    if (policy.max_text_bytes == 0 || policy.max_text_bytes > text::max_chat_text_bytes ||
        static_cast<std::size_t>(policy.guest_slow_mode) >= slow_mode_names.size() ||
        policy.guest_slow_mode_interval <= std::chrono::seconds::zero() ||
        policy.guest_slow_mode_interval > std::chrono::seconds(max_slow_mode_seconds)) {
        throw std::invalid_argument("Invalid chat policy");
    }
}
void validate_welcome(std::string_view message, bool enabled) {
    if (message.empty() && !enabled) { return; }
    if (message.size() > max_welcome_bytes ||
        !text::valid_configuration_text(message, text::ConfigurationText::message) ||
        !text::valid_chat_text(message)) {
        throw std::invalid_argument("Invalid chat welcome message");
    }
}
void validate_settings(const Settings& settings) {
    validate(settings.flood);
    validate_policy(settings.policy);
    validate_welcome(settings.welcome_message, settings.welcome_enabled);
    validate_welcome(settings.motd, false);
}
} // namespace dc24h::chat
