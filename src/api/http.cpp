#include "dc24h/api/http.hpp"
#include "dc24h/platform/inet.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdio>
#include <ctime>

namespace dc24h::api {
namespace {
bool tchar(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
        std::string_view("!#$%&'*+-.^_`|~").find(static_cast<char>(c)) != std::string_view::npos;
}
char lower(char c) {
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
}

bool equal_header(std::string_view left, std::string_view right) {
    return std::ranges::equal(left, right, [](char a, char b) { return lower(a) == lower(b); });
}

std::string_view trim(std::string_view value) {
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) { value.remove_prefix(1); }
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) { value.remove_suffix(1); }
    return value;
}

bool hex_digit(char c) {
    return (c >= '0' && c <= '9') || (lower(c) >= 'a' && lower(c) <= 'f');
}

bool host_character(char c) {
    return (c >= '0' && c <= '9') || (lower(c) >= 'a' && lower(c) <= 'z') ||
        std::string_view("-._~!$&'()*+;=").find(c) != std::string_view::npos;
}

bool ip_literal(std::string_view value) {
    if (value.empty()) { return false; }
    if (lower(value.front()) == 'v') {
        const auto dot = value.find('.');
        return dot != std::string_view::npos && dot > 1 && dot + 1 < value.size() &&
            std::ranges::all_of(value.substr(1, dot - 1), hex_digit) &&
            std::ranges::all_of(value.substr(dot + 1), [](char c) { return c == ':' || host_character(c); });
    }
    std::array<char, INET6_ADDRSTRLEN> address{};
    if (value.size() >= address.size()) { return false; }
    std::ranges::copy(value, address.begin());
    in6_addr binary{};
    return ::inet_pton(AF_INET6, address.data(), &binary) == 1;
}

bool valid_host(std::string_view value) {
    if (value.empty()) { return false; }
    std::string_view port;
    if (value.front() == '[') {
        const auto close = value.find(']');
        if (close == std::string_view::npos || !ip_literal(value.substr(1, close - 1))) { return false; }
        port = value.substr(close + 1);
    } else {
        const auto colon = value.find(':');
        const auto name = value.substr(0, colon);
        if (name.empty()) { return false; }
        for (std::size_t i = 0; i < name.size(); ++i) {
            if (host_character(name[i])) { continue; }
            if (name[i] != '%' || i + 2 >= name.size() || !hex_digit(name[i + 1]) || !hex_digit(name[i + 2])) {
                return false;
            }
            i += 2;
        }
        if (colon != std::string_view::npos) { port = value.substr(colon); }
    }
    if (port.empty()) { return true; }
    if (port.front() != ':' || port.size() == 1) { return false; }
    const auto* end = port.data() + port.size();
    unsigned number{};
    const auto [last, error] = std::from_chars(port.data() + 1, end, number);
    return error == std::errc{} && last == end && number <= 65535;
}

bool parse_headers(std::string_view bytes, FormPolicy forms, Request& request, std::size_t& length) {
    const auto first_end = bytes.find("\r\n");
    const auto line = bytes.substr(0, first_end);
    if (line.size() > 1024) { return false; }
    const auto space = line.find(' ');
    const auto last = line.rfind(' ');
    if (space == std::string_view::npos || last == space || line.substr(last + 1) != "HTTP/1.1") {
        return false;
    }
    const auto method = line.substr(0, space);
    const auto target = line.substr(space + 1, last - space - 1);
    if (method.empty() || !std::ranges::all_of(method, tchar) ||
        target.empty() || target.front() != '/' || target.starts_with("//") ||
        target.find_first_of(" \t#") != std::string_view::npos) { return false; }
    const bool allow_form = forms.all_paths || std::ranges::find(forms.paths, target) != forms.paths.end();
    const auto form_limit = target == stage4_admin_path ? max_stage4_admin_form_bytes : max_form_bytes;
    std::array<std::string_view, max_header_count> headers{};
    std::size_t count = 0;
    bool host = false, form = false;
    std::string_view authorization, grant, session, csrf;
    for (auto offset = first_end + 2; offset < bytes.size() - 2;) {
        const auto next = bytes.find("\r\n", offset);
        const auto header = bytes.substr(offset, next - offset);
        offset = next + 2;
        const auto colon = header.find(':');
        const auto name = header.substr(0, colon);
        if (colon == std::string_view::npos || name.empty() || !std::ranges::all_of(name, tchar) ||
            count == headers.size() || std::any_of(headers.begin(), headers.begin() + static_cast<std::ptrdiff_t>(count),
                [name](auto previous) { return equal_header(name, previous); })) {
            return false;
        }
        headers[count++] = name;
        const auto value = trim(header.substr(colon + 1));
        if (std::ranges::any_of(value, [](unsigned char c) { return c < 32 || c > 126; }) ||
            equal_header(name, "transfer-encoding") || equal_header(name, "expect") || equal_header(name, "upgrade")) {
            return false;
        }
        if (equal_header(name, "content-length")) {
            if (!allow_form) {
                if (value != "0") { return false; }
            } else {
                if (value.empty() || (value.size() > 1 && value.front() == '0')) { return false; }
                const auto* end = value.data() + value.size();
                const auto [last_byte, error] = std::from_chars(value.data(), end, length);
                if (error != std::errc{} || last_byte != end || length > form_limit) { return false; }
            }
        } else if (equal_header(name, "content-type")) {
            form = value == "application/x-www-form-urlencoded";
        } else if (equal_header(name, "host")) {
            if (!valid_host(value)) { return false; }
            host = true;
        } else if (equal_header(name, "authorization")) {
            authorization = value;
        } else if (equal_header(name, "x-dc24h-admin-grant")) {
            if (!valid_token(value)) { return false; }
            grant = value;
        } else if (equal_header(name, "x-dc24h-session")) {
            if (value.size() != 32 || !std::ranges::all_of(value, [](char c) { return hex_digit(c) && lower(c) == c; })) {
                return false;
            }
            session = value;
        } else if (equal_header(name, "x-dc24h-csrf")) {
            if (!valid_token(value)) { return false; }
            csrf = value;
        }
    }
    if (!host || (length != 0 && (method != "POST" || !form))) { return false; }
    request.method = method;
    request.target = target;
    request.authorization = authorization;
    request.admin_grant = grant;
    request.admin_session = session;
    request.admin_csrf = csrf;
    return true;
}
} // namespace

Request::~Request() { erase_credentials(); }

void Request::erase_credentials() noexcept {
    for (auto* secret : {&authorization, &admin_grant, &admin_session, &admin_csrf, &body}) {
        OPENSSL_cleanse(secret->data(), secret->size());
        secret->clear();
    }
}

ParseState RequestParser::parse(std::string_view bytes, Request& request, FormPolicy forms) {
    if (failure_ != ParseState::incomplete) { return failure_; }
    if (bytes.size() > max_request_bytes) { return failure_ = ParseState::too_large; }
    for (; scanned_ < bytes.size(); ++scanned_) {
        if (header_end_ == 0 && scanned_ == max_header_bytes) { return failure_ = ParseState::too_large; }
        const auto c = static_cast<unsigned char>(bytes[scanned_]);
        const bool after_cr = scanned_ > 0 && bytes[scanned_ - 1] == '\r';
        if ((c == '\n') != after_cr || (c < 32 && c != '\r' && c != '\n' && c != '\t') || c > 126) {
            return failure_ = ParseState::invalid;
        }
        if (header_end_ == 0 && c == '\n' && scanned_ >= 3 && bytes[scanned_ - 2] == '\n') {
            header_end_ = scanned_ + 1;
            if (!parse_headers(bytes.substr(0, header_end_), forms, request, body_length_)) {
                return failure_ = ParseState::invalid;
            }
        }
    }
    if (header_end_ == 0) {
        return bytes.size() == max_header_bytes ? (failure_ = ParseState::too_large) : ParseState::incomplete;
    }
    const auto end = header_end_ + body_length_;
    const auto request_limit = request.target == stage4_admin_path ? max_request_bytes : max_header_bytes;
    if (end > request_limit || bytes.size() > request_limit) { return failure_ = ParseState::too_large; }
    if (bytes.size() < end) { return ParseState::incomplete; }
    if (bytes.size() != end || bytes.back() == '\r') { return failure_ = ParseState::invalid; }
    request.body = bytes.substr(header_end_, body_length_);
    return ParseState::complete;
}

ParseResult parse_request(std::string_view bytes, bool allow_form) {
    RequestParser parser;
    ParseResult result;
    result.state = parser.parse(bytes, result.request, {allow_form});
    if (result.state != ParseState::complete) { return {result.state, {}}; }
    return result;
}

bool valid_token(std::string_view token) noexcept {
    return token.size() == 64 && std::ranges::all_of(token, hex_digit);
}
bool authenticate(std::string_view authorization, std::string_view token) noexcept {
    if (token.size() != 64 || authorization.size() != 71 || authorization[6] != ' ') { return false; }
    constexpr std::string_view scheme = "bearer";
    for (std::size_t i = 0; i < scheme.size(); ++i) {
        auto c = authorization[i];
        if (c >= 'A' && c <= 'Z') { c = static_cast<char>(c + ('a' - 'A')); }
        if (c != scheme[i]) { return false; }
    }
    return CRYPTO_memcmp(authorization.data() + 7, token.data(), 64) == 0;
}
std::string response(unsigned int status, std::string_view json, bool head, std::string_view allow) {
    const auto reason = status == 200 ? "OK" : status == 401 ? "Unauthorized" :
        status == 404 ? "Not Found" : status == 405 ? "Method Not Allowed" :
        status == 403 ? "Forbidden" : status == 409 ? "Conflict" : status == 429 ? "Too Many Requests" :
        status == 501 ? "Not Implemented" : status == 503 ? "Service Unavailable" :
        status == 431 ? "Request Header Fields Too Large" : "Bad Request";
    std::string result = "HTTP/1.1 " + std::to_string(status) + " " + reason + "\r\n";
    const auto now = std::time(nullptr);
    std::tm utc{};
    char date[64]{};
    // Use numeric time fields and fixed English names regardless of process locale.
#ifdef _WIN32
    const bool have_utc = ::gmtime_s(&utc, &now) == 0;
#else
    const bool have_utc = ::gmtime_r(&now, &utc) != nullptr;
#endif
    if (have_utc) {
        constexpr const char* days[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
        constexpr const char* months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
        std::snprintf(date, sizeof(date), "%s, %02d %s %04d %02d:%02d:%02d GMT",
            days[utc.tm_wday], utc.tm_mday, months[utc.tm_mon], utc.tm_year + 1900,
            utc.tm_hour, utc.tm_min, utc.tm_sec);
        result += std::string("Date: ") + date + "\r\n";
    }
    result += "Content-Type: application/json; charset=utf-8\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n";
    if (status == 401) { result += "WWW-Authenticate: Bearer realm=\"dc24h-admin\"\r\n"; }
    if (status == 405) {
        result += "Allow: ";
        result += allow.empty() ? std::string_view("GET") : allow;
        result += "\r\n";
    }
    result += "Content-Length: " + std::to_string(json.size()) + "\r\n\r\n";
    if (!head) { result += json; }
    return result;
}
} // namespace dc24h::api
