#pragma once

#include <cstddef>
#include <span>
#include <string>
#include <string_view>

namespace dc24h::api {
inline constexpr std::size_t max_header_bytes = 8192;
inline constexpr std::size_t max_request_bytes = 16 * 1024;
inline constexpr std::size_t max_header_count = 32;
inline constexpr std::size_t max_form_bytes = 7000;
inline constexpr std::size_t max_stage4_admin_form_bytes = 12 * 1024;
inline constexpr std::string_view stage4_admin_path = "/api/v1/stage4/admin";

struct Request {
    std::string method;
    std::string target;
    std::string authorization;
    // Exact 64 hex digits when the client sent X-DC24H-Admin-Grant. Empty when absent.
    std::string admin_grant;
    // Exact 32 lowercase hex digits when the client sent X-DC24H-Session. Empty when absent.
    std::string admin_session;
    // Exact 64 hex digits when the client sent X-DC24H-Csrf. Empty when absent.
    std::string admin_csrf;
    std::string body;

    ~Request();
    void erase_credentials() noexcept;
};
enum class ParseState { incomplete, complete, invalid, too_large };
struct ParseResult {
    ParseState state{ParseState::incomplete};
    Request request;
};

struct FormPolicy {
    bool all_paths{};
    std::span<const std::string_view> paths{};
};

// Reads a growing prefix of one request. The bytes already supplied must
// remain unchanged until parsing finishes. Each header is parsed only once.
class RequestParser {
public:
    [[nodiscard]] ParseState parse(std::string_view bytes, Request& request, FormPolicy forms = {});
    [[nodiscard]] bool headers_complete() const noexcept { return header_end_ != 0; }

private:
    std::size_t scanned_{};
    std::size_t header_end_{};
    std::size_t body_length_{};
    ParseState failure_{ParseState::incomplete};
};

// Strict bodyless HTTP/1.1 subset: CRLF, one Host, no duplicate headers,
// no Transfer-Encoding/Expect/Upgrade, Content-Length absent or exactly 0.
// One request per connection. Already received trailing bytes are rejected.
// The separate maintenance server may opt into bounded ASCII form bodies on
// POST with exact Content-Length; the serving hub retains the bodyless subset.
[[nodiscard]] ParseResult parse_request(std::string_view bytes, bool allow_form = false);
[[nodiscard]] bool valid_token(std::string_view token) noexcept;
[[nodiscard]] bool authenticate(std::string_view authorization, std::string_view token) noexcept;
[[nodiscard]] std::string response(unsigned int status, std::string_view json, bool head = false,
    std::string_view allow = {});
} // namespace dc24h::api
