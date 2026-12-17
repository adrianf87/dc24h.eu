#pragma once

#include <chrono>
#include <optional>
#include <string>
#include <vector>

namespace dc24h::operations {

struct CommandOptions {
    std::chrono::seconds timeout{5};
    bool capture = true;
    std::optional<std::vector<std::string>> environment;
};

std::optional<std::string> command(std::vector<std::string> args, CommandOptions options = {});

} // namespace dc24h::operations
