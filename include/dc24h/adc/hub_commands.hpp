#pragma once

#include <string_view>

namespace dc24h::adc {
[[nodiscard]] bool reserved_hub_command(std::string_view canonical_name) noexcept;
}
