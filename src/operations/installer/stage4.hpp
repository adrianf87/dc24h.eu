#pragma once

#include <filesystem>
#include <span>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace dc24h::installer {

nlohmann::json planned_manifest(const std::filesystem::path& source, const std::filesystem::path& node);
std::filesystem::path stage4_webadmin_bundle_directory(const std::filesystem::path& source);
std::vector<std::string> stage4_webadmin_build_scripts(const std::filesystem::path& source);
int stage4_install(std::span<char*> arguments);

} // namespace dc24h::installer
