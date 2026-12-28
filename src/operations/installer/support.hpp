#pragma once

#include <array>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace dc24h::installer {

inline constexpr auto unified_unit = "dc24h.eu.service";
inline constexpr std::array hub_language_codes{"us", "pl"};

std::string default_hub_name(std::string_view value);
std::string default_hub_home(std::string_view name);
bool valid_hub_home(std::string_view value);
nlohmann::json install_paths(const std::optional<std::string>& home);
void check_home(const std::filesystem::path& home, bool create);
nlohmann::json release_services(const std::filesystem::path& source);
std::vector<std::string> managed_units();
std::vector<std::string> installation_units();
void check_remote_gateway_stopped();
nlohmann::json release_features(const std::filesystem::path& source);
bool webadmin_ready();

} // namespace dc24h::installer
