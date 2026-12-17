#pragma once

#include <filesystem>
#include <span>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace dc24h::installer {

nlohmann::json release_metadata(const std::filesystem::path& source);
std::vector<std::filesystem::path> stage4_migrations(const std::filesystem::path& source);
nlohmann::json migration_levels(const std::filesystem::path& source);
nlohmann::json read_upgrade_manifest(const std::filesystem::path& source);
void require_upgrade_path(const nlohmann::json& manifest, const nlohmann::json& installed);
std::filesystem::path approved_checkout(const std::filesystem::path& source);
std::string shipped_procedures(const std::filesystem::path& directory, const nlohmann::json& ledger);
int upgrade_manifest_command(std::span<char*> arguments);

} // namespace dc24h::installer
