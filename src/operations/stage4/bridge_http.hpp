#pragma once

#include <chrono>
#include <filesystem>
#include <map>
#include <span>
#include <string>
#include <string_view>

namespace dc24h::stage4::http {

using Headers = std::map<std::string, std::string>;
using Clock = std::chrono::steady_clock;

void initialize_curl();

struct Request {
    std::string method, target;
    Headers headers;

    std::string_view header(const char* name) const;
};

class Input {
public:
    explicit Input(int socket) : socket_(socket) {}
    Request request();
    std::size_t read(std::span<char> buffer, Clock::time_point deadline);
    std::string body(std::size_t bytes);

private:
    int socket_;
    std::string buffered_;
    std::size_t offset_ = 0;
};

struct Response {
    unsigned status;
    std::string body;

    Response(unsigned code, std::string text);
    ~Response();
    Response(Response&& other) noexcept;
    Response& operator=(Response&& other) noexcept;
};

Response upstream(const std::filesystem::path& socket, std::string_view method, std::string_view path,
                  const std::string& token, const Headers& grants, std::string_view body,
                  std::chrono::seconds timeout, std::size_t limit);
void reply(int socket, unsigned status, std::string_view body);

} // namespace dc24h::stage4::http
