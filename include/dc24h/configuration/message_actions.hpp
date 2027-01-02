#pragma once

#include "dc24h/hub/message_actions.hpp"
#include "dc24h/hub/message_template.hpp"

#include <nlohmann/json_fwd.hpp>

namespace dc24h::configuration {

[[nodiscard]] nlohmann::json message_action_json(const hub::MessageAction& rule);
[[nodiscard]] hub::MessageAction parse_message_action(const nlohmann::json& value);
[[nodiscard]] hub::MessageAction parse_message_action_line(std::string_view value);
[[nodiscard]] std::string message_actions_revision(const hub::MessageActions* actions);
[[nodiscard]] hub::MessageTemplateCheck check_message_action(const hub::MessageActionSource& source);

} // namespace dc24h::configuration
