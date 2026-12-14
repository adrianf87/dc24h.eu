#include "ncdc_ports.hpp"

#include <cerrno>
#include <system_error>

namespace process_test {

sockaddr_in ipv4_loopback_endpoint(unsigned port, bool other_scope) {
    require(port <= 65535, "Invalid loopback port");
    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    endpoint.sin_port = htons(static_cast<std::uint16_t>(port));
    endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK + (other_scope ? 1U : 0U));
    return endpoint;
}

ActivePort reserve_active_port(int kind, bool cross_scope, unsigned attempts, const PortBinder& bind_port) {
    require((kind == SOCK_STREAM || kind == SOCK_DGRAM) && attempts > 0, "Invalid active port reservation");
    const auto bind = [&](const Fd& socket, unsigned port, bool other_scope) {
        const auto address = ipv4_loopback_endpoint(port, other_scope);
        const int result = bind_port ? bind_port(socket.get(), address) :
            ::bind(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address));
        if (result != 0) {
            throw std::system_error(errno, std::generic_category(), "Bind ncdc reservation");
        }
    };

    for (unsigned attempt = 0; attempt < attempts; ++attempt) {
        ActivePort result{Fd(::socket(AF_INET, kind | SOCK_CLOEXEC, 0)),
                          Fd(cross_scope ? ::socket(AF_INET, kind | SOCK_CLOEXEC, 0) : -1), 0};
        require(result.reservation.get() >= 0 && (!cross_scope || result.conflict.get() >= 0),
                "Cannot open ncdc reservation sockets");
        try {
            unsigned candidate = 0;
            if (cross_scope) {
                bind(result.conflict, 0, true);
                if (kind == SOCK_STREAM && ::listen(result.conflict.get(), 1) != 0) {
                    throw std::system_error(errno, std::generic_category(), "Listen on ncdc conflict socket");
                }
                candidate = ipv4_socket_port(result.conflict);
            }
            const int reuse = 1;
            if (::setsockopt(result.reservation.get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) != 0) {
                throw std::system_error(errno, std::generic_category(), "Configure ncdc port reservation");
            }
            bind(result.reservation, candidate, false);
        } catch (const std::system_error& error) {
            if (cross_scope && error.code().value() == EADDRINUSE) {
                continue;
            }
            throw;
        }
        result.number = ipv4_socket_port(result.reservation);
        return result;
    }
    throw std::runtime_error("Cannot reserve active ncdc port on both loopback addresses");
}

} // namespace process_test
