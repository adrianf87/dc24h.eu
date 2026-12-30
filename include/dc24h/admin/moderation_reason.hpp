#pragma once

#include <algorithm>
#include <array>
#include <string_view>

namespace dc24h::admin {

struct ModerationReason {
    std::string_view code, polish, english;
};

inline constexpr std::array moderation_reasons{
    ModerationReason{"other", "", ""},
    ModerationReason{"flood", "Zbyt wiele wiadomości na czacie.", "Too many chat messages."},
    ModerationReason{"harassment", "Nękanie użytkowników huba.", "Harassment of hub users."},
    ModerationReason{"private_messages", "Uciążliwe wiadomości prywatne.", "Disruptive private messages."},
    ModerationReason{"hub_rules", "Naruszenie regulaminu huba.", "Violation of the hub rules."},
    ModerationReason{"technical", "Połącz się ponownie z hubem.", "Reconnect to the hub."},
    ModerationReason{"cooldown", "Krótka przerwa w dostępie do huba.", "A short break from hub access."}
};

[[nodiscard]] inline const ModerationReason* moderation_reason(std::string_view code) noexcept {
    const auto found = std::ranges::find(moderation_reasons, code, &ModerationReason::code);
    return found == moderation_reasons.end() ? nullptr : &*found;
}

[[nodiscard]] inline bool moderation_operation_id(std::string_view id) noexcept {
    if (id.size() != 36) { return false; }
    for (std::size_t i = 0; i < id.size(); ++i) {
        const auto c = id[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') { return false; }
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

} // namespace dc24h::admin
