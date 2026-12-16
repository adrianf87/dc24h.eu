#pragma once

#include <filesystem>
#include <initializer_list>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace dc24h::twilight {
namespace fs = std::filesystem;
using Json = nlohmann::json;

inline constexpr auto previous_sha = "5cd7b571fd974cbb7d59d8e4478185ff819e248a";
inline constexpr auto ubuntu_images = {"ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"};
inline constexpr auto proofs = {
    "actual_two_distinct_package_names", "clean_old_name_install", "new_name_refused_without_explicit_old_purge",
    "failed_new_install_refused_and_old_name_restored", "explicit_old_to_new_migration",
    "legacy_install_refused_while_twilight_installed", "actual_new_to_old_name_rollback",
    "binary_and_account_admin_hashes_verified", "inert_package_units_not_enabled_or_active",
    "systemd_owner_marker_required", "systemd_conflict_stopped_old_without_parallel_activation",
    "synthetic_systemd_rollback_restored_old"
};

bool lower_hex(std::string_view text, std::size_t length);
void write_report(const fs::path& path, const Json& report);
Json migration_gate(const Json& report, std::string_view sha, std::string_view image);
Json preflight(const fs::path& root, std::string_view sha, std::string_view image);
std::vector<std::string> preflight_files();

} // namespace dc24h::twilight
