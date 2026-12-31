#pragma once

#include <cstddef>
#include <string_view>

namespace dc24h::text {
inline constexpr std::size_t max_configuration_file_bytes = 64 * 1024;
inline constexpr std::string_view utf8_bom = "\xEF\xBB\xBF";

[[nodiscard]] constexpr std::string_view without_utf8_bom(std::string_view value) noexcept {
    if (value.starts_with(utf8_bom)) { value.remove_prefix(utf8_bom.size()); }
    return value;
}

enum class ConfigurationText { file, path, technical, message };
[[nodiscard]] bool valid_configuration_text(std::string_view value, ConfigurationText kind) noexcept;
} // namespace dc24h::text
