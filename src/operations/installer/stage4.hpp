#pragma once

#include <filesystem>
#include <span>
#include <string_view>

#include <nlohmann/json.hpp>

namespace dc24h::installer {

nlohmann::json planned_manifest(const std::filesystem::path& source, const std::filesystem::path& node);
int stage4_install(std::span<char*> arguments);

} // namespace dc24h::installer
