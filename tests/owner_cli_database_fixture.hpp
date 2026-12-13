#pragma once

#include "process_test_support.hpp"

namespace process_test {
void exercise_owner_cli(const std::string& binary, const fs::path& config, const MariaDb& database,
                        const fs::path& source);
}
