#pragma once

#include "internal.hpp"

namespace dc24h::adc::login_detail {

using admin::HubCommand;

inline constexpr std::string_view hubinfo_usage = "!hubinfo [motd | limits | session | network | chat | capacity | peaks | notices | display]";

struct HubCommandInfo {
    HubCommand command;
    std::string_view name, usage, summary;
};

std::string_view hub_command_name(HubCommand command) noexcept;
const HubCommandInfo* find_hub_command(const Message& message, bool to_bot) noexcept;
std::string hub_help(std::string_view name, accounts::Role role, const LoginLimits& limits);

} // namespace dc24h::adc::login_detail
