#pragma once

#include "dc24h/security/limits.hpp"

namespace dc24h::windows {
enum class Deadline { none, immediate, terminal, handshake, partial, output, login, idle };

// Pure policy so the IOCP owner and its portable regression tests use the
// same deadlines regardless of how late a kernel completion is dequeued.
struct TransportDeadlines {
    security::Clock::time_point accepted, last, output, partial;
    std::optional<security::Clock::time_point> closing, eof;
    bool immediate, handshake, negotiating;

    [[nodiscard]] Deadline expired(security::Clock::time_point now, const security::Limits& limits,
                                   std::chrono::seconds idle_timeout = std::chrono::minutes(10)) const noexcept {
        if (immediate) { return Deadline::immediate; }
        if ((eof && now >= *eof + limits.close_timeout) || (closing && now >= *closing + limits.close_timeout)) {
            return Deadline::terminal;
        }
        if (closing) { return Deadline::none; }
        const auto idle = idle_timeout.count() == 0 && negotiating ? std::chrono::minutes(10) : idle_timeout;
        const bool login_expired = negotiating && now >= accepted + limits.login_timeout;
        const bool idle_expired = idle.count() != 0 && now >= last + idle;
        if (handshake && (now >= accepted + limits.tls_handshake_timeout || login_expired || idle_expired)) {
            return Deadline::handshake;
        }
        if (now >= partial) { return Deadline::partial; }
        if (now >= output) { return Deadline::output; }
        if (login_expired) { return Deadline::login; }
        if (idle_expired) { return Deadline::idle; }
        return Deadline::none;
    }
};
} // namespace dc24h::windows
