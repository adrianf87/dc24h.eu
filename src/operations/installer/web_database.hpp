#pragma once

#include <nlohmann/json.hpp>

namespace dc24h::installer {
nlohmann::json web_database(const nlohmann::json& args);
} // namespace dc24h::installer
