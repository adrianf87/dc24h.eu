#pragma once

#include "upgrade.hpp"

#include <optional>
#include <string_view>

namespace dc24h::installer {

nlohmann::json current_release(upgrade::Database& database, const std::string& name);
nlohmann::json current_inventory(upgrade::Database& database, const std::string& name);
void verify_installation(upgrade::Database& database, const std::string& name, const std::string& id);
upgrade::Strings recovery_paths(const std::optional<std::string>& home);
void check_stopped();
upgrade::Strings installed_unit_paths();
void remove_installed_units(const nlohmann::json& indexed, const upgrade::Strings& target_units);
nlohmann::json recovery_operation(std::string_view operation, const nlohmann::json& args);

} // namespace dc24h::installer
