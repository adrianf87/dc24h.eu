#pragma once

#include "process_test_support.hpp"

#include <functional>
#include <netinet/in.h>

namespace process_test {

sockaddr_in ipv4_loopback_endpoint(unsigned port, bool other_scope = false);

struct ActivePort {
    Fd reservation;
    Fd conflict;
    unsigned number;
};

using PortBinder = std::function<int(int, const sockaddr_in&)>;

// Keep both sockets until the client advertises the port. The client can bind
// over the non-listening SO_REUSEADDR reservation at 127.0.0.1.
ActivePort reserve_active_port(int kind, bool cross_scope = false, unsigned attempts = 64,
                               const PortBinder& bind_port = {});

} // namespace process_test
