#pragma once

#include <cstddef>

namespace dc24h::adc {
inline constexpr std::size_t default_client_output_bytes = 256 * 1024;
inline constexpr std::size_t maximum_client_output_bytes = 16 * 1024 * 1024;

[[nodiscard]] constexpr bool valid_client_output_bytes(std::size_t bytes) noexcept {
    return bytes >= 128 && bytes <= maximum_client_output_bytes;
}
} // namespace dc24h::adc
