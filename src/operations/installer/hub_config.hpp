#pragma once

#include <nlohmann/json.hpp>

namespace dc24h::installer {
nlohmann::json render_hub_config(const nlohmann::json& request);
} // namespace dc24h::installer
