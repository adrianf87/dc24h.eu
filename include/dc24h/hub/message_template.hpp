#pragma once

#include "dc24h/hub/message_actions.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace dc24h::hub {

[[nodiscard]] inline auto message_action_file(const MessageActionSource& source, std::string_view country) noexcept {
    auto file = source.files.find("");
    if (file != source.files.end()) { return file; }
    if (!country.empty()) { file = source.files.find(country); }
    return file == source.files.end() ? source.files.find("XX") : file;
}

enum class MessageVariableScope { hub, caller, private_caller };

struct MessageVariable {
    std::string_view key;
    MessageVariableScope scope;
    bool sender{};
};

inline constexpr std::array message_variables{
    MessageVariable{"USERS", MessageVariableScope::hub},
    MessageVariable{"MAX_USERS", MessageVariableScope::hub},
    MessageVariable{"FREE_USER_SLOTS", MessageVariableScope::hub},
    MessageVariable{"USERS_ACTIVE", MessageVariableScope::hub},
    MessageVariable{"USERS_PASSIVE", MessageVariableScope::hub},
    MessageVariable{"USERSPEAK", MessageVariableScope::hub},
    MessageVariable{"UPTIME", MessageVariableScope::hub},
    MessageVariable{"VERSION", MessageVariableScope::hub},
    MessageVariable{"VERSION_DATE", MessageVariableScope::hub},
    MessageVariable{"HUBNAME", MessageVariableScope::hub},
    MessageVariable{"HUBTOPIC", MessageVariableScope::hub},
    MessageVariable{"HUBDESC", MessageVariableScope::hub},
    MessageVariable{"TOTAL_SHARE", MessageVariableScope::hub},
    MessageVariable{"TOTAL_FILES", MessageVariableScope::hub},
    MessageVariable{"SHAREPEAK", MessageVariableScope::hub},
    MessageVariable{"ss", MessageVariableScope::hub},
    MessageVariable{"mm", MessageVariableScope::hub},
    MessageVariable{"HH", MessageVariableScope::hub},
    MessageVariable{"DD", MessageVariableScope::hub},
    MessageVariable{"MM", MessageVariableScope::hub},
    MessageVariable{"YY", MessageVariableScope::hub},
    MessageVariable{"NICK", MessageVariableScope::caller, true},
    MessageVariable{"CLASS", MessageVariableScope::caller},
    MessageVariable{"CLASSNAME", MessageVariableScope::caller},
    MessageVariable{"SHARE", MessageVariableScope::caller},
    MessageVariable{"SHARE_EXACT", MessageVariableScope::caller},
    MessageVariable{"MODE", MessageVariableScope::caller},
    MessageVariable{"CLI_TLS", MessageVariableScope::caller},
    MessageVariable{"CLI_NAT", MessageVariableScope::caller},
    MessageVariable{"PARALL", MessageVariableScope::private_caller},
    MessageVariable{"PAR1", MessageVariableScope::private_caller, true},
    MessageVariable{"END1", MessageVariableScope::private_caller},
    MessageVariable{"IP", MessageVariableScope::private_caller},
    MessageVariable{"HOST", MessageVariableScope::private_caller},
    MessageVariable{"CC", MessageVariableScope::private_caller},
    MessageVariable{"CN", MessageVariableScope::private_caller},
    MessageVariable{"CITY", MessageVariableScope::private_caller},
    MessageVariable{"TLS", MessageVariableScope::private_caller},
};

[[nodiscard]] inline constexpr const MessageVariable* message_variable(std::string_view key) noexcept {
    const auto found = std::ranges::find(message_variables, key, &MessageVariable::key);
    return found == message_variables.end() ? nullptr : &*found;
}

struct MessagePlaceholder {
    std::size_t start, end;
    std::string_view key;
    [[nodiscard]] bool closed() const noexcept { return end != std::string_view::npos; }
};

[[nodiscard]] inline std::optional<MessagePlaceholder> message_placeholder(std::string_view text) noexcept {
    const auto start = text.find("%[");
    if (start == text.npos) { return {}; }
    const auto end = text.find(']', start + 2);
    return MessagePlaceholder{start, end, text.substr(start + 2, end == text.npos ? text.npos : end - start - 2)};
}

inline constexpr std::size_t max_message_template_warnings = 24;

struct MessageTemplateWarning {
    std::string_view code, field, description;
    std::string variable, country;
    friend bool operator==(const MessageTemplateWarning&, const MessageTemplateWarning&) = default;
};

struct MessageTemplateCheck {
    std::vector<MessageTemplateWarning> warnings;
    bool truncated{};
};

} // namespace dc24h::hub
