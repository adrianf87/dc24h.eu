#pragma once

#include <string_view>

namespace dc24h::text {
enum class ConfigurationText { file, path, technical, message };
[[nodiscard]] bool valid_configuration_text(std::string_view value, ConfigurationText kind) noexcept;
} // namespace dc24h::text
