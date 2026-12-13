#pragma once

#include "process_test_support.hpp"

#include <nlohmann/json.hpp>

#include <map>

namespace process_test {

struct ApiCredentials {
    fs::path endpoint;
    std::string token;
};

struct ApiResponse {
    unsigned status;
    std::map<std::string, std::string> headers;
    std::string body;
};

ApiCredentials enable_api(const fs::path& ini, const fs::path& directory);
Fd connect_api(const fs::path& endpoint);
std::string read_api_reply(const Fd& socket, std::size_t limit = 1024 * 1024);
std::string api_request_head(std::string_view method, std::string_view target, std::string_view token);
ApiResponse parse_api_reply(std::string_view reply, std::string_view protocol = "HTTP/1.1");
ApiResponse request_api(const fs::path& endpoint, std::string_view method, std::string_view target,
                        std::string_view token);
nlohmann::json fetch_status(const fs::path& endpoint, std::string_view token,
                            std::string_view target = "/api/v1/status");

} // namespace process_test
