#pragma once

#include <filesystem>
#include <span>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace dc24h::installer {

nlohmann::json planned_manifest(const std::filesystem::path& source, const std::filesystem::path& node);
void validate_stage4_release_files(const std::filesystem::path& checkout, const std::filesystem::path& build,
                                   const nlohmann::json& manifest);
std::filesystem::path stage4_webadmin_bundle_directory(const std::filesystem::path& source);
std::vector<std::string> stage4_webadmin_build_scripts(const std::filesystem::path& source);
void reload_msmtp_profile();
int stage4_install(std::span<char*> arguments);

} // namespace dc24h::installer
