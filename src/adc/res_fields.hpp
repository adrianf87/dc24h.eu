#pragma once

#include "dc24h/adc/res.hpp"

namespace dc24h::adc::detail {
// Check the complete DRES and borrow its token from the input. An empty view
// denotes an absent TO field, since an explicitly empty token is invalid.
[[nodiscard]] std::variant<std::string_view, ResError> checked_res_token(const Message& message);
} // namespace dc24h::adc::detail
