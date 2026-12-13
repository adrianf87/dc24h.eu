#pragma once

#include "beta_test_support.hpp"

namespace beta_test {
void require_sandbox_properties(std::string_view unit, std::string_view runner,
                                const std::function<std::string(std::vector<std::string>)>& invoke);
void rehearse_systemd(const fs::path& installed, const fs::path& config, const fs::path& directory);
} // namespace beta_test
