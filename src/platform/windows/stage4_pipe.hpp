#pragma once

#include "dc24h/api/server.hpp"
#include "dc24h/platform/windows.hpp"

#include <thread>

namespace dc24h::windows {

std::jthread start_stage4_api(const std::string& path, PipeTokenPrincipals principals, api::AccountHandler handler);
std::string stage4_api_request(const std::string& path, const PipeTokenPrincipals& principals, std::string_view request);

} // namespace dc24h::windows
