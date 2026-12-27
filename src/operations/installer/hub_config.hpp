#pragma once

#include <nlohmann/json.hpp>

#include <string>
#include <string_view>

namespace dc24h::installer {
nlohmann::json render_hub_config(const nlohmann::json& request);
std::string merge_hub_config(std::string_view installed, std::string_view generated);
} // namespace dc24h::installer
