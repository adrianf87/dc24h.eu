#pragma once

#include "dc24h/adc/serializer.hpp"
#include "dc24h/adc/sid.hpp"

#include <algorithm>
#include <bitset>

namespace dc24h::adc::wire {

constexpr bool alpha(char c) noexcept { return c >= 'A' && c <= 'Z'; }
constexpr bool alnum(char c) noexcept { return alpha(c) || (c >= '0' && c <= '9'); }
constexpr bool control(unsigned char c) noexcept { return c < 0x20 || c == 0x7f; }

// The name must have passed parse_named_parameter.
class NamedFieldSet final {
public:
    bool insert(std::string_view name) noexcept {
        const auto second = name[1] >= 'A' ? name[1] - 'A' : name[1] - '0' + 26;
        const auto index = static_cast<std::size_t>((name[0] - 'A') * 36 + second);
        if (fields_[index]) { return false; }
        fields_[index] = true;
        return true;
    }
private:
    std::bitset<26 * 36> fields_;
};

constexpr bool command_name(std::string_view name) noexcept {
    return name.size() == 3 && alpha(name[0]) && alnum(name[1]) && alnum(name[2]);
}

constexpr bool valid_type(MessageType type) noexcept {
    return std::string_view("BCDEFHIU").find(static_cast<char>(type)) != std::string_view::npos;
}

constexpr bool with_source(MessageType type) noexcept {
    using enum MessageType;
    return type == broadcast || type == direct || type == echo || type == feature || type == udp;
}

constexpr bool with_target(MessageType type) noexcept {
    return type == MessageType::direct || type == MessageType::echo;
}

inline bool sid(std::string_view value) noexcept { return Sid::parse(value).has_value(); }
inline bool cid(std::string_view value) noexcept {
    // Length depends on the negotiated hash.
    return !value.empty() && std::all_of(value.begin(), value.end(), [](char c) {
        return alpha(c) || (c >= '2' && c <= '7');
    });
}

std::optional<ParseError> validate_arguments(Command command, const std::vector<std::string>& values,
                                             std::optional<std::size_t>& positional_count);

// Apply the serializer's exact syntax and escaped-size checks without emitting wire bytes.
std::optional<SerializeError> validate_encoding(const Message& message);

} // namespace dc24h::adc::wire
