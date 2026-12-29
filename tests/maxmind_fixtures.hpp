#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

namespace dc24h::test {
inline std::string fixture_database(std::string_view edition, std::uint64_t epoch, std::string_view city = {}) {
    // Both branches of the one 24-bit node point to the same record or to the empty marker.
    std::string data(city.empty() ? "\0\0\1\0\0\1" : "\0\0\x11\0\0\x11", 6);
    data.append(16, '\0');
    const auto text = [&](std::string_view value) {
        if (value.size() > 28) { throw std::invalid_argument("Unexpected fixture data string"); }
        data += static_cast<char>((2U << 5U) | value.size());
        data += value;
    };
    const auto integer = [&](unsigned type, std::uint64_t value, unsigned width) {
        data += static_cast<char>((type < 8 ? type << 5U : 0U) | width);
        if (type >= 8) { data += static_cast<char>(type - 7); }
        for (unsigned index = width; index != 0; --index) {
            data += static_cast<char>((value >> (8U * (index - 1))) & 255U);
        }
    };
    const auto map = [&](unsigned size) { data += static_cast<char>((7U << 5U) | size); };
    if (!city.empty()) {
        map(2);
        text("country"); map(2); text("iso_code"); text("PL"); text("names"); map(1); text("en"); text("Poland");
        text("city"); map(1); text("names"); map(1); text("en"); text(city);
    }
    data += "\xab\xcd\xefMaxMind.com";
    map(9);
    text("node_count"); integer(6, 1, 1);
    text("record_size"); integer(5, 24, 1);
    text("ip_version"); integer(5, 4, 1);
    text("database_type"); text(edition);
    text("languages"); integer(11, 0, 0);
    text("binary_format_major_version"); integer(5, 2, 1);
    text("binary_format_minor_version"); integer(5, 0, 0);
    text("build_epoch"); integer(9, epoch, 8);
    text("description"); integer(7, 0, 0);
    return data;
}
} // namespace dc24h::test
