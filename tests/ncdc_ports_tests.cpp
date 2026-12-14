#include "ncdc_ports.hpp"

#include <cerrno>
#include <iostream>
#include <iterator>
#include <system_error>

namespace {
using namespace process_test;

int bind_to(int socket, const sockaddr_in& address) {
    return ::bind(socket, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
}

auto descriptor_count() {
    return std::distance(fs::directory_iterator("/proc/self/fd"), fs::directory_iterator{});
}

void collision(int kind) {
    const Fd occupied(::socket(AF_INET, kind | SOCK_CLOEXEC, 0));
    require(occupied.get() >= 0 && bind_to(occupied.get(), ipv4_loopback_endpoint(0)) == 0,
            "Cannot occupy candidate port");
    if (kind == SOCK_STREAM) {
        require(::listen(occupied.get(), 1) == 0, "Cannot listen on candidate port");
    }
    const auto busy = ipv4_socket_port(occupied);
    const auto descriptors = descriptor_count();
    unsigned selections = 0;
    const auto binder = [&](int socket, const sockaddr_in& address) {
        if (address.sin_port == 0 && ++selections == 1) {
            return bind_to(socket, ipv4_loopback_endpoint(busy, true));
        }
        require(descriptor_count() == descriptors + 2, "Reservation leaked a previous socket");
        return bind_to(socket, address);
    };
    {
        const auto reservation = reserve_active_port(kind, true, 64, binder);
        require(selections >= 2 && reservation.number != busy, "Collision was not retried");
        for (const bool other_scope : {false, true}) {
            const Fd probe(::socket(AF_INET, kind | SOCK_CLOEXEC, 0));
            require(probe.get() >= 0, "Cannot open conflict probe");
            require(bind_to(probe.get(), ipv4_loopback_endpoint(reservation.number, other_scope)) == -1 &&
                    errno == EADDRINUSE, "Reserved port was bindable");
        }
    }
    require(descriptor_count() == descriptors, "Reservation leaked sockets");
}

void allocation_errors() {
    const auto descriptors = descriptor_count();
    unsigned tries = 0;
    try {
        reserve_active_port(SOCK_STREAM, true, 64, [&](int, const sockaddr_in&) {
            ++tries;
            errno = EACCES;
            return -1;
        });
        require(false, "Unexpected reservation after EACCES");
    } catch (const std::system_error& error) {
        require(error.code().value() == EACCES, "Wrong allocation error");
    }
    require(tries == 1 && descriptor_count() == descriptors, "EACCES was retried or leaked sockets");
    tries = 0;
    try {
        reserve_active_port(SOCK_DGRAM, true, 3, [&](int, const sockaddr_in&) {
            ++tries;
            errno = EADDRINUSE;
            return -1;
        });
        require(false, "Unexpected reservation after EADDRINUSE");
    } catch (const std::runtime_error& error) {
        require(std::string_view(error.what()) == "Cannot reserve active ncdc port on both loopback addresses",
                "Wrong error after exhausted retries");
    }
    require(tries == 3 && descriptor_count() == descriptors, "Collision retries were unbounded or leaked sockets");

    tries = 0;
    try {
        const auto reservation = reserve_active_port(SOCK_STREAM, false, 64, [&](int socket, const sockaddr_in& address) {
            ++tries;
            return bind_to(socket, address);
        });
        require(reservation.number != 0 && reservation.conflict.get() == -1, "Invalid single-scope reservation");
        throw std::system_error(EADDRINUSE, std::generic_category(), "Caller failed");
    } catch (const std::system_error& error) {
        require(error.code().value() == EADDRINUSE && std::string_view(error.what()).starts_with("Caller failed"),
                "Wrong caller error");
    }
    require(tries == 1 && descriptor_count() == descriptors, "Caller failure was retried or leaked sockets");
}
} // namespace

int main() try {
    collision(SOCK_STREAM);
    collision(SOCK_DGRAM);
    allocation_errors();
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
