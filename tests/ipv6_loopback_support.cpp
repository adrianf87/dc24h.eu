#include "ipv6_loopback_support.hpp"
#include "process_test_support.hpp"

#include <netinet/in.h>
#include <sys/socket.h>

#include <cerrno>
#include <cstdlib>
#include <ostream>
#include <system_error>

namespace process_test {

bool ipv6_loopback_available(int probe_error) {
    switch (probe_error) {
    case 0:
        return true;
    case EADDRNOTAVAIL:
    case EAFNOSUPPORT:
    case EPROTONOSUPPORT:
        return false;
    default:
        throw std::system_error(probe_error, std::generic_category(), "Cannot probe IPv6 loopback");
    }
}

bool ipv6_loopback_available() {
    const Fd probe(::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (probe.get() < 0) {
        return ipv6_loopback_available(errno);
    }
    sockaddr_in6 endpoint{};
    endpoint.sin6_family = AF_INET6;
    endpoint.sin6_addr = in6addr_loopback;
    return ipv6_loopback_available(
        ::bind(probe.get(), reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) == 0 ? 0 : errno);
}

bool ipv6_loopback_required() {
    const auto* strict = std::getenv("DC24H_REQUIRE_IPV6_LOOPBACK");
    return strict != nullptr && std::string_view(strict) == "1";
}

bool cover_ipv6(bool available, bool required, std::ostream& diagnostics) {
    if (available) {
        return true;
    }
    require(!required, "IPv6 ::1 is unavailable: strict dual-stack test coverage required");
    diagnostics << "SKIP IPv6 subcases: cannot bind ::1; IPv4 coverage only. "
                   "Repeat with DC24H_REQUIRE_IPV6_LOOPBACK=1 on an IPv6-capable host.\n";
    return false;
}

} // namespace process_test
