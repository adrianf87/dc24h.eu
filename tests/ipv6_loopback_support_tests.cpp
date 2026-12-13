#include "adc_process_test_peer.hpp"
#include "ipv6_loopback_support.hpp"
#include "process_test_command.hpp"

#include <arpa/inet.h>

#include <cerrno>
#include <iostream>
#include <sstream>
#include <system_error>

namespace {
using namespace process_test;

void check_policy() {
    std::ostringstream diagnostics;
    require(cover_ipv6(true, false, diagnostics) && cover_ipv6(true, true, diagnostics));
    require(diagnostics.str().empty());
    require(!cover_ipv6(false, false, diagnostics));
    contains(diagnostics.str(), "SKIP IPv6");
    contains(diagnostics.str(), "IPv4 coverage only");
    try {
        cover_ipv6(false, true, diagnostics);
        require(false, "Strict coverage accepted IPv4-only");
    } catch (const std::runtime_error& error) {
        contains(error.what(), "strict dual-stack");
    }
    require(ipv6_loopback_available(0));
    for (const int error : {EADDRNOTAVAIL, EAFNOSUPPORT, EPROTONOSUPPORT}) {
        require(!ipv6_loopback_available(error));
    }
    try {
        ipv6_loopback_available(EPERM);
        require(false, "Unexpected socket failure was swallowed");
    } catch (const std::system_error& error) {
        require(error.code() == std::errc::operation_not_permitted);
    }
}

Fd connect_ipv6(unsigned port) {
    Fd socket(::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0));
    require(socket.get() >= 0);
    sockaddr_in6 address{};
    address.sin6_family = AF_INET6;
    address.sin6_port = htons(static_cast<std::uint16_t>(port));
    address.sin6_addr = in6addr_loopback;
    const timeval limit{3, 0};
    require(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)) == 0);
    require(::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit)) == 0);
    require(::connect(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0);
    return socket;
}

void check_shared_port(const std::string& binary) {
    if (!cover_ipv6(ipv6_loopback_available(), ipv6_loopback_required(), std::cerr)) {
        return;
    }
    unsigned port;
    {
        const auto reserved = bind_ipv4_loopback();
        port = ipv4_socket_port(reserved);
    }
    const TestDirectory directory("dc24h-dual-stack");
    const auto log = directory.path / "hub.log";
    const auto suffix = ':' + std::to_string(port);
    Child hub({binary, "--listen", "127.0.0.1" + suffix, "--listen", "[::1]" + suffix, "--max-connections", "2"}, log);
    require(wait_hub_listener(hub, log, "Network listening on [::1]:") == port);
    AdcPeer ipv4(connect_ipv4_loopback(port));
    AdcPeer ipv6(connect_ipv6(port));
    ipv4.handshake();
    ipv6.handshake();
    AdcPeer refused_ipv4(connect_ipv4_loopback(port));
    AdcPeer refused_ipv6(connect_ipv6(port));
    refused_ipv4.expect_eof();
    refused_ipv6.expect_eof();
    hub.stop("dual-stack hub");
    contains(read_file(log), "accepted=2 rejected=2");
}
} // namespace

int main(int argc, char** argv) {
    try {
        process_test::require(argc == 1 || argc == 2, "Expected an optional hub executable");
        if (argc == 1) {
            check_policy();
        } else {
            check_shared_port(argv[1]);
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
