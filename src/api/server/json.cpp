#include "internal.hpp"

namespace dc24h::api::server_detail {

std::string json_text(std::string_view text) {
    constexpr std::string_view hex = "0123456789abcdef";
    std::string value = "\"";
    for (const char character : text) {
        const auto byte = static_cast<unsigned char>(character);
        if (byte < 0x20) {
            value += "\\u00";
            value += hex[byte >> 4];
            value += hex[byte & 0x0f];
        } else {
            if (byte == '"' || byte == '\\') { value += '\\'; }
            value += character;
        }
    }
    return value + '"';
}

} // namespace dc24h::api::server_detail
