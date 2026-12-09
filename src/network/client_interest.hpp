#pragma once

#include <sys/epoll.h>

#include <cstdint>

namespace dc24h::network {

class ClientInterest final {
public:
    static constexpr std::uint32_t input = EPOLLIN | EPOLLRDHUP;

    void observe(std::uint32_t events) noexcept { peer_fin_ |= (events & (EPOLLRDHUP | EPOLLHUP)) != 0; }
    void end_input() noexcept { peer_fin_ = true; }

    [[nodiscard]] std::uint32_t mask(bool read, bool write) const noexcept {
        // EPOLLIN carries any unread bytes and EOF after the first FIN notification.
        return (read ? EPOLLIN : 0U) | (write ? EPOLLOUT : 0U) | (peer_fin_ ? 0U : EPOLLRDHUP);
    }

    [[nodiscard]] static bool ready(std::uint32_t events, bool write) noexcept {
        // A hangup can make reads complete with buffered data or EOF.
        return (events & (write ? EPOLLOUT : input | EPOLLHUP)) != 0;
    }

private:
    bool peer_fin_{};
};

} // namespace dc24h::network
