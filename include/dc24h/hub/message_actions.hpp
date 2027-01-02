#pragma once

#include "dc24h/accounts/account.hpp"
#include "dc24h/hub/message_schedule.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>

namespace dc24h::hub {

inline constexpr std::size_t max_message_actions = 16;
inline constexpr std::size_t max_message_definition_bytes = 1024;
inline constexpr std::size_t max_rendered_message_bytes = 4096;
inline constexpr unsigned min_message_interval_seconds = 10;
inline constexpr unsigned max_message_interval_seconds = 604800;
inline constexpr std::string_view message_action_key = "message_action=";
inline constexpr std::string_view message_country_marker = "%[CC]";

enum MessageActionFlag : unsigned {
    private_message = 2,
    on_login = 4,
    on_help = 8,
    inline_text = 16,
    substitute = 32,
    broadcast = 64,
    paused = 128,
    optional_broadcast = 256,
    on_topic_change = 512,
    localized_broadcast = 1024,
};
inline constexpr unsigned message_action_flags =
    private_message | on_login | on_help | inline_text | substitute | broadcast | paused | optional_broadcast |
    on_topic_change | localized_broadcast;

struct MessageAction {
    std::string command, definition, description, sender;
    accounts::Role minimum{accounts::Role::guest};
    accounts::Role maximum{accounts::Role::owner};
    unsigned flags{inline_text};
    unsigned interval_seconds{};
    std::optional<MessageScheduleWindow> schedule_window{};
    [[nodiscard]] bool is_paused() const noexcept { return (flags & paused) != 0; }
    bool operator==(const MessageAction&) const = default;
};

struct MessageActionSource {
    MessageAction rule;
    // Country-coded files are keyed by uppercase ISO code. "XX" is the fallback.
    std::map<std::string, std::string, std::less<>> files;
    // Runtime profile metadata. Rule JSON contains the persisted settings only.
    std::uint64_t lifetime_generation{}, schedule_generation{};
    bool operator==(const MessageActionSource&) const = default;
};

using MessageActions = std::map<std::string, MessageActionSource, std::less<>>;

[[nodiscard]] inline bool missing_message_fallback(const MessageActionSource& source) noexcept {
    return (source.rule.flags & broadcast) && !source.files.empty() &&
        !source.files.contains("") && !source.files.contains("XX");
}

[[nodiscard]] inline std::string_view message_source_state(const MessageActionSource& source) noexcept {
    if (source.rule.flags & inline_text) { return "available"; }
    if (source.files.empty()) { return "unavailable"; }
    if (missing_message_fallback(source)) {
        return (source.rule.flags & localized_broadcast) ? "partial" : "unavailable";
    }
    return "available";
}

[[nodiscard]] inline bool valid_message_country(std::string_view code) noexcept {
    return code.size() == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z';
}

[[nodiscard]] inline std::string canonical_message_command(std::string_view command) {
    std::string name(command);
    for (char& ch : name) {
        if (ch >= 'A' && ch <= 'Z') { ch = static_cast<char>(ch - 'A' + 'a'); }
    }
    return name;
}

[[nodiscard]] inline bool valid_message_command(std::string_view name) noexcept {
    if (name.size() < 2 || name.size() > 32 || (name.front() != '+' && name.front() != '!')) { return false; }
    for (const char ch : name.substr(1)) {
        if ((ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '_' && ch != '-') { return false; }
    }
    return true;
}

} // namespace dc24h::hub
