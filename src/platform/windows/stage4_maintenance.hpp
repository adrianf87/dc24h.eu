#pragma once

#include <nlohmann/json.hpp>
#include <stop_token>
#include <string>
#include <string_view>

namespace dc24h::windows::maintenance {
inline constexpr std::size_t header_limit = 16U << 10;

struct Error : std::runtime_error {
    Error(unsigned code, const char* message) : std::runtime_error(message), status(code) {}
    unsigned status;
};

void serve(std::stop_token stop, void (*ready)());
std::string request(const std::string& token_path, std::string_view header);
nlohmann::json host_operation(nlohmann::json request, std::stop_token stop, bool local_operator = false);
} // namespace dc24h::windows::maintenance
