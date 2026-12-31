#pragma once

#include <filesystem>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>

namespace dc24h::remote_pilot {

struct Request {
    std::string_view host;
    unsigned port;
    long timeout_seconds;
    std::string_view method;
    std::string_view path;
    std::string_view accept;
};

struct Response {
    long status = 0;
    std::multimap<std::string, std::string> headers;
};

using Connector = std::function<Response(const Request&)>;

class CheckError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

std::size_t check_endpoints(const Connector& connect);
std::size_t check_https(const std::filesystem::path& ca);

} // namespace dc24h::remote_pilot
