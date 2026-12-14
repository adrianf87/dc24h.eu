#include "internal.hpp"

namespace dc24h::network::tcp_detail {

[[noreturn]] void system_failure(const char* operation) {
    throw std::system_error(errno, std::generic_category(), operation);
}

sockaddr_storage socket_address(const Endpoint& endpoint, socklen_t& size) {
    if (endpoint.address.find('\0') != std::string::npos) {
        throw std::invalid_argument("Listener address must not contain NUL bytes");
    }
    sockaddr_storage storage{};
    auto* ipv4 = reinterpret_cast<sockaddr_in*>(&storage);
    if (::inet_pton(AF_INET, endpoint.address.c_str(), &ipv4->sin_addr) == 1) {
        ipv4->sin_family = AF_INET;
        ipv4->sin_port = htons(endpoint.port);
        size = sizeof(sockaddr_in);
        return storage;
    }
    auto* ipv6 = reinterpret_cast<sockaddr_in6*>(&storage);
    if (::inet_pton(AF_INET6, endpoint.address.c_str(), &ipv6->sin6_addr) == 1) {
        if (IN6_IS_ADDR_V4MAPPED(&ipv6->sin6_addr)) {
            throw std::invalid_argument("Use an IPv4 listener for an IPv4-mapped address");
        }
        ipv6->sin6_family = AF_INET6;
        ipv6->sin6_port = htons(endpoint.port);
        size = sizeof(sockaddr_in6);
        return storage;
    }
    throw std::invalid_argument("Listener address must be a numeric IPv4 or IPv6 address");
}

std::string bound_address(int fd) {
    sockaddr_storage storage{};
    socklen_t size = sizeof(storage);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&storage), &size) == -1) {
        system_failure("getsockname");
    }
    std::array<char, INET6_ADDRSTRLEN> text{};
    const bool ipv6 = storage.ss_family == AF_INET6;
    const auto* v4 = reinterpret_cast<const sockaddr_in*>(&storage);
    const auto* v6 = reinterpret_cast<const sockaddr_in6*>(&storage);
    const void* address = ipv6 ? static_cast<const void*>(&v6->sin6_addr)
                               : static_cast<const void*>(&v4->sin_addr);
    if (::inet_ntop(storage.ss_family, address, text.data(), text.size()) == nullptr) {
        system_failure("inet_ntop");
    }
    const auto port = ntohs(ipv6 ? v6->sin6_port : v4->sin_port);
    return (ipv6 ? "[" + std::string(text.data()) + "]" : std::string(text.data())) +
           ":" + std::to_string(port);
}

int add_watch(int epoll_fd, int fd, std::uint64_t token, std::uint32_t flags) noexcept {
    epoll_event event{};
    event.events = flags;
    event.data.u64 = token;
    return ::epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &event) == -1 ? errno : 0;
}

void watch(int epoll_fd, int fd, std::uint64_t token, std::uint32_t flags) {
    if (const auto error = add_watch(epoll_fd, fd, token, flags)) {
        throw std::system_error(error, std::generic_category(), "epoll_ctl ADD");
    }
}

bool watch_resource_error(int error) noexcept { return error == ENOMEM || error == ENOSPC; }

void update_client_interest(int epoll_fd, int fd, std::uint64_t token, std::uint32_t interest) {
    epoll_event event{};
    event.events = interest;
    event.data.u64 = token;
    if (::epoll_ctl(epoll_fd, EPOLL_CTL_MOD, fd, &event) == -1) {
        system_failure("epoll_ctl MOD");
    }
}

// Canonical identities are used only by the in-memory admission limiter.
std::string peer_identity(const sockaddr_storage& address) {
    std::array<char, INET6_ADDRSTRLEN> text{};
    int family = address.ss_family;
    const void* bytes = nullptr;
    if (family == AF_INET) {
        bytes = &reinterpret_cast<const sockaddr_in*>(&address)->sin_addr;
    } else if (family == AF_INET6) {
        const auto& ipv6 = reinterpret_cast<const sockaddr_in6*>(&address)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(&ipv6)) { family = AF_INET; bytes = &ipv6.s6_addr[12]; }
        else { bytes = &ipv6; }
    } else { throw std::runtime_error("Unsupported peer address family"); }
    if (::inet_ntop(family, bytes, text.data(), text.size()) == nullptr) { system_failure("inet_ntop peer"); }
    return std::string(family == AF_INET ? "4:" : "6:") + text.data();
}

std::string_view peer_ipv6_prefix(const sockaddr_storage& address) noexcept {
    if (address.ss_family != AF_INET6) { return {}; }
    const auto& ip = reinterpret_cast<const sockaddr_in6*>(&address)->sin6_addr;
    if (IN6_IS_ADDR_V4MAPPED(&ip)) { return {}; }
    return {reinterpret_cast<const char*>(ip.s6_addr), 8};
}

unsigned peer_port(const sockaddr_storage& remote) noexcept {
    return remote.ss_family == AF_INET
        ? ntohs(reinterpret_cast<const sockaddr_in*>(&remote)->sin_port)
        : ntohs(reinterpret_cast<const sockaddr_in6*>(&remote)->sin6_port);
}

} // namespace dc24h::network::tcp_detail

namespace dc24h::network {
using namespace tcp_detail;

bool protect_tcp_socket(int fd, std::chrono::milliseconds user_timeout) noexcept {
    if (fd < 0) { return false; }
    const auto milliseconds = user_timeout.count();
    if (milliseconds < 1 || milliseconds > 86400000) { return false; }
    const int buffer = socket_buffer_bytes;
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer)) != 0) { return false; }
    if (::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buffer, sizeof(buffer)) != 0) { return false; }
    const auto timeout = static_cast<unsigned int>(milliseconds);
    return ::setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout, sizeof(timeout)) == 0;
}

Endpoint parse_endpoint(std::string_view text) {
    const bool bracketed = text.starts_with('[');
    const auto separator = bracketed ? text.find("]:") : text.find(':');
    if (separator == std::string_view::npos || separator == 0 ||
        (bracketed && separator == 1)) {
        throw std::invalid_argument("Expected IPv4:port or [IPv6]:port");
    }
    const auto address = bracketed ? text.substr(1, separator - 1) : text.substr(0, separator);
    const auto port_text = text.substr(separator + (bracketed ? 2 : 1));
    unsigned int port{};
    const auto [end, error] = std::from_chars(port_text.data(), port_text.data() + port_text.size(), port);
    if (error != std::errc{} || end != port_text.data() + port_text.size() || port > 65535) {
        throw std::invalid_argument("Listener port must be an integer from 0 to 65535");
    }
    Endpoint endpoint{std::string(address), static_cast<std::uint16_t>(port)};
    socklen_t size{};
    const auto storage = socket_address(endpoint, size);
    if ((storage.ss_family == AF_INET6) != bracketed) {
        throw std::invalid_argument("Use brackets only for IPv6 listeners");
    }
    return endpoint;
}

} // namespace dc24h::network
