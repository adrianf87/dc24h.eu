#pragma once

#include <algorithm>
#include <string_view>

namespace dc24h::operations {

inline std::string_view trim_http_ows(std::string_view value) noexcept {
    const auto first = value.find_first_not_of(" \t");
    return first == value.npos ? std::string_view{} : value.substr(first, value.find_last_not_of(" \t") - first + 1);
}

inline bool same_http_token(std::string_view left, std::string_view right) noexcept {
    const auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c; };
    return std::ranges::equal(left, right, [&](char a, char b) { return lower(a) == lower(b); });
}

// Match the private API's media-type policy: at most one UTF-8 charset parameter.
inline bool utf8_media_type(std::string_view value, std::string_view expected) noexcept {
    const auto semicolon = value.find(';');
    if (!same_http_token(trim_http_ows(value.substr(0, semicolon)), expected)) { return false; }
    if (semicolon == value.npos) { return true; }
    const auto parameter = value.substr(semicolon + 1);
    const auto equals = parameter.find('=');
    if (equals == parameter.npos || !same_http_token(trim_http_ows(parameter.substr(0, equals)), "charset")) {
        return false;
    }
    const auto charset = trim_http_ows(parameter.substr(equals + 1));
    return same_http_token(charset, "utf-8") || same_http_token(charset, "\"utf-8\"");
}

} // namespace dc24h::operations
