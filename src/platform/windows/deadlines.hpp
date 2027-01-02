#pragma once

#include "dc24h/security/limits.hpp"

#include <algorithm>

namespace dc24h::windows {
enum class Deadline { none, immediate, terminal, handshake, partial, output, login, idle };

// Pure policy so the IOCP owner and its portable regression tests use the
// same deadlines regardless of how late a kernel completion is dequeued.
struct TransportDeadlines {
    using TimePoint = security::Clock::time_point;
    TimePoint accepted, last, output, partial;
    std::optional<TimePoint> closing, eof;
    bool immediate, handshake, negotiating;

    [[nodiscard]] TimePoint next(const security::Limits& limits, std::chrono::seconds idle_timeout) const noexcept {
        if (immediate) { return TimePoint::min(); }
        const auto terminal = security::terminal_deadline(closing, eof, limits.close_timeout);
        if (closing) { return terminal; }
        return std::min({terminal, handshake_deadline(limits), partial, output,
                         login_deadline(limits), idle_deadline(idle_timeout)});
    }

    [[nodiscard]] Deadline expired(TimePoint now, const security::Limits& limits,
                                   std::chrono::seconds idle_timeout = std::chrono::minutes(10)) const noexcept {
        if (immediate) { return Deadline::immediate; }
        if (now >= security::terminal_deadline(closing, eof, limits.close_timeout)) {
            return Deadline::terminal;
        }
        if (closing) { return Deadline::none; }
        const bool login_expired = now >= login_deadline(limits);
        const bool idle_expired = now >= idle_deadline(idle_timeout);
        if (handshake && (now >= handshake_deadline(limits) || login_expired || idle_expired)) {
            return Deadline::handshake;
        }
        if (now >= partial) { return Deadline::partial; }
        if (now >= output) { return Deadline::output; }
        if (login_expired) { return Deadline::login; }
        if (idle_expired) { return Deadline::idle; }
        return Deadline::none;
    }

private:
    [[nodiscard]] TimePoint handshake_deadline(const security::Limits& limits) const noexcept {
        return handshake ? accepted + limits.tls_handshake_timeout : TimePoint::max();
    }
    [[nodiscard]] TimePoint login_deadline(const security::Limits& limits) const noexcept {
        return negotiating ? accepted + limits.login_timeout : TimePoint::max();
    }
    [[nodiscard]] TimePoint idle_deadline(std::chrono::seconds timeout) const noexcept {
        if (timeout.count() == 0 && negotiating) { timeout = std::chrono::minutes(10); }
        return timeout.count() == 0 ? TimePoint::max() : last + timeout;
    }
};
} // namespace dc24h::windows
