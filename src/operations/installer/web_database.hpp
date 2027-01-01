#pragma once

#include "upgrade.hpp"

namespace dc24h::installer {
nlohmann::json web_database(const nlohmann::json& args, const upgrade::InterruptionCheck& check = {});
} // namespace dc24h::installer
