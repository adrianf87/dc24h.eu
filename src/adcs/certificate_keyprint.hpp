#pragma once

#include "dc24h/adcs/keyprint.hpp"

#include <openssl/sha.h>
#include <openssl/x509.h>

#include <optional>

namespace dc24h::adcs {

inline std::optional<Keyprint> certificate_keyprint(const X509* leaf) noexcept {
    std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
    unsigned size{};
    if (!leaf || X509_digest(leaf, EVP_sha256(), digest.data(), &size) != 1 || size != digest.size()) { return {}; }
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    Keyprint result{};
    std::size_t written = 0;
    unsigned bits = 0;
    unsigned available = 0;
    for (const auto byte : digest) {
        bits = (bits << 8U) | byte;
        available += 8;
        while (available >= 5) {
            available -= 5;
            result[written++] = alphabet[(bits >> available) & 31U];
        }
    }
    if (available) { result[written] = alphabet[(bits << (5U - available)) & 31U]; }
    return result;
}

} // namespace dc24h::adcs
