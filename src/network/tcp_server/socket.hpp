#pragma once

#include "dc24h/network/tcp_server.hpp"
#include <sys/socket.h>
#include <unistd.h>
#include <utility>

namespace dc24h::network::tcp_detail {

class Fd final {
public:
    explicit Fd(int value = -1) noexcept : value_(value) {}
    ~Fd() { if (value_ >= 0) { ::close(value_); } }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&& other) noexcept : value_(std::exchange(other.value_, -1)) {}
    Fd& operator=(Fd&& other) noexcept {
        if (this != &other) {
            if (value_ >= 0) { ::close(value_); }
            value_ = std::exchange(other.value_, -1);
        }
        return *this;
    }
    [[nodiscard]] int get() const noexcept { return value_; }
private:
    int value_;
};

[[noreturn]] void system_failure(const char* operation);
sockaddr_storage socket_address(const Endpoint& endpoint, socklen_t& size);
std::string bound_address(int fd);
int add_watch(int epoll_fd, int fd, std::uint64_t token, std::uint32_t flags) noexcept;
void watch(int epoll_fd, int fd, std::uint64_t token, std::uint32_t flags);
bool watch_resource_error(int error) noexcept;
void update_client_interest(int epoll_fd, int fd, std::uint64_t token, std::uint32_t interest);
std::string peer_identity(const sockaddr_storage& address);
std::string_view peer_ipv6_prefix(const sockaddr_storage& address) noexcept;
unsigned peer_port(const sockaddr_storage& remote) noexcept;

} // namespace dc24h::network::tcp_detail
