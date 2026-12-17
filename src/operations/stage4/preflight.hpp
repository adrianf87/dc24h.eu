#pragma once

#include <nlohmann/json.hpp>
#include <string_view>

namespace dc24h::stage4 {

nlohmann::json evaluate_listeners(std::string_view output);

} // namespace dc24h::stage4
