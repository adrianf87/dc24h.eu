#pragma once

#include <nlohmann/json.hpp>

namespace dc24h::installer {
nlohmann::json web_form(const nlohmann::json& context, const nlohmann::json& values);
} // namespace dc24h::installer
