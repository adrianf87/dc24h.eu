#pragma once

#include "dc24h/adc/inf.hpp"
#include "dc24h/users/user.hpp"

namespace dc24h::adc {
// Project a validated ClientInfo using its verified public CID. The expected
// SID must match the validated INF source. The caller manages the SID lease
// and checks registry uniqueness and readiness.
[[nodiscard]] std::optional<users::User> user_from_info(const ClientInfo& info, Sid sid);
} // namespace dc24h::adc
