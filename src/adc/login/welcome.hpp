#pragma once

#include "internal.hpp"

namespace dc24h::adc::login_detail {

SharedHubMessageFrame welcome_packet(const std::optional<std::string>& text);
std::string message_field(const hub::Profile& profile, std::string_view label, std::string_view value);
SharedHubMessageFrame topic_packet(const hub::Profile& profile);
std::string format_uptime(std::chrono::seconds elapsed, const hub::Profile& profile);
std::string format_share(long double bytes);
bool default_welcome(const std::optional<std::string>& welcome) noexcept;

} // namespace dc24h::adc::login_detail
