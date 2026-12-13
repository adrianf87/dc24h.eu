#pragma once

#include "beta_test_support.hpp"

namespace beta_test {
inline constexpr int smoke_runs = 1024;
inline constexpr int smoke_seed = 424242;
inline constexpr auto smoke_timeout = 180s;
inline constexpr std::size_t smoke_log_limit = 1024 * 1024;

void verify_smoke_runner(std::string_view image, std::string_view sha, std::string_view head,
                         const Json& environment, const Json& host);
int completed_smoke_runs(int status, const std::string& diagnostic, double elapsed);
std::pair<int, double> bounded_smoke(const fs::path& executable, const fs::path& corpus, std::size_t input_limit);
Json smoke_report(std::string_view image, std::string_view sha, std::string_view profile,
                  std::size_t input_limit, int runs, double elapsed);
std::size_t smoke_input_limit(std::string_view profile);
} // namespace beta_test
