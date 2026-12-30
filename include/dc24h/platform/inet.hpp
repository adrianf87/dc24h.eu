#pragma once

#include <algorithm>
#include <array>
#include <string_view>

// inet_pton, inet_ntop and the address types used by the shared protocol.
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace dc24h::platform {

[[nodiscard]] inline bool parse_ip_literal(int family, std::string_view input,
                                           std::array<unsigned char, 16>& bytes) noexcept {
    std::array<char, INET6_ADDRSTRLEN> address{};
    if (input.empty() || input.size() >= address.size() || input.find('\0') != std::string_view::npos) {
        return false;
    }
    std::copy(input.begin(), input.end(), address.begin());
    return ::inet_pton(family, address.data(), bytes.data()) == 1;
}

} // namespace dc24h::platform
