#pragma once

#include <string_view>

namespace dc24h::text {

enum class NfcCheck { valid, invalid_utf8, not_normalized };

// Validate caller-bounded text with the installed utf8proc Unicode tables.
// Scratch storage is proportional to the input. Allocation failure propagates.
[[nodiscard]] NfcCheck check_nfc(std::string_view text);

} // namespace dc24h::text
