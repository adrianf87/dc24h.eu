#pragma once

#include "dc24h/network/tcp_server.hpp"
#include "dc24h/platform/inet.hpp"

namespace dc24h::network::tcp_detail {
#ifdef _WIN32
using SocketLength = int;
#else
using SocketLength = socklen_t;
#endif

sockaddr_storage socket_address(const Endpoint& endpoint, SocketLength& size);
std::string format_endpoint(std::string_view address, std::uint16_t port);
} // namespace dc24h::network::tcp_detail
