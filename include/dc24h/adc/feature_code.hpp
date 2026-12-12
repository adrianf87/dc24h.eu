#pragma once

#include <string_view>

namespace dc24h::adc {

// Use the ADC 1.0.4 section 3.2 wire grammar in every consumer, including
// legacy extension names with digits before the last position.
[[nodiscard]] constexpr bool valid_feature_code(std::string_view code) noexcept {
    if (code.size() != 4 || code.front() < 'A' || code.front() > 'Z') { return false; }
    for (const char ch : code.substr(1)) {
        if (!(ch >= 'A' && ch <= 'Z') && !(ch >= '0' && ch <= '9')) { return false; }
    }
    return true;
}

} // namespace dc24h::adc
