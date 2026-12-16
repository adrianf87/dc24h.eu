#pragma once

#include <string_view>

#include <nlohmann/json.hpp>

namespace dc24h::installer {
nlohmann::json recovery_operation(std::string_view operation, const nlohmann::json& args);
} // namespace dc24h::installer
