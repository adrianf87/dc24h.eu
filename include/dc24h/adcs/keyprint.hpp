#pragma once

#include <array>
#include <string_view>

namespace dc24h::adcs {

// Unpadded RFC 4648 Base32 of the SHA-256 digest of the DER leaf certificate.
using Keyprint = std::array<char, 52>;
inline constexpr std::string_view keyprint_prefix = "SHA256/";

} // namespace dc24h::adcs
