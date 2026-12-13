#pragma once

#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace dc24h::service {

struct Program {
    std::string name;
    std::vector<std::string> command;
    std::filesystem::path directory;
    std::vector<std::string> environment;
};

struct Readiness {
    std::function<bool()> bridge;
    std::function<bool()> webadmin;
    std::function<void(std::string_view)> notify;
};

void supervise(std::vector<Program> programs, const std::filesystem::path& auth_pid, const Readiness& readiness);

} // namespace dc24h::service
