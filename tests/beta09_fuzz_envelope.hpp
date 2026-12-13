#pragma once

#include "beta_fuzz_smoke.hpp"

#include <array>

namespace beta_test {
inline constexpr std::array fuzz_profiles{"adc_parser", "adc_fragments"};

Json fuzz_envelope(std::string_view sha, std::string_view image, const Json& records);
} // namespace beta_test
