#pragma once

#include "dc24h/adc/res.hpp"

namespace dc24h::adc::detail {
// Check the complete DRES and borrow the TO value and its parameter position.
// An empty view indicates that TO is absent.
struct ResToken {
    std::string_view value;
    std::size_t parameter{};
};
[[nodiscard]] std::variant<ResToken, ResError> checked_res_token(const Message& message);

// The caller supplies the TO parameter index from this validated message.
[[nodiscard]] inline std::string_view res_token_at(const Message& message, std::size_t parameter) noexcept {
    auto value = std::string_view(message.parameters[parameter]);
    value.remove_prefix(2);
    return value;
}
} // namespace dc24h::adc::detail
