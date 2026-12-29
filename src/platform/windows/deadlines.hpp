#pragma once

#include "dc24h/security/limits.hpp"

namespace dc24h::windows {
// Pure policy so the IOCP owner and its portable regression tests use the
// same deadlines regardless of how late a kernel completion is dequeued.
struct TransportDeadlines {
    security::Clock::time_point accepted, last, output, partial;
    std::optional<security::Clock::time_point> closing, eof;
    bool immediate, handshake, negotiating;

    [[nodiscard]] bool permits(security::Clock::time_point now, const security::Limits& limits,
                               std::chrono::seconds idle_timeout = std::chrono::minutes(10)) const noexcept {
        if (immediate || (eof && now >= *eof + limits.close_timeout)) { return false; }
        if (closing) { return now < *closing + limits.close_timeout; }
        const auto idle = idle_timeout.count() == 0 && negotiating ? std::chrono::minutes(10) : idle_timeout;
        return now < output && now < partial &&
               (!handshake || now < accepted + limits.tls_handshake_timeout) &&
               (!negotiating || now < accepted + limits.login_timeout) &&
               (idle.count() == 0 || now < last + idle);
    }
};
} // namespace dc24h::windows
