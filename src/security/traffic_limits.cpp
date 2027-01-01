#include "dc24h/security/limits.hpp"

#include <algorithm>

namespace dc24h::security {
namespace {
Clock::time_point after(Clock::time_point at, Clock::duration duration) noexcept {
    return at > Clock::time_point::max() - duration ? Clock::time_point::max() : at + duration;
}
}

Clock::time_point terminal_deadline(std::optional<Clock::time_point> closing,
                                   std::optional<Clock::time_point> tcp_eof, std::chrono::seconds timeout) noexcept {
    const auto unset = Clock::time_point::max();
    return after(std::min(closing.value_or(unset), tcp_eof.value_or(unset)), timeout);
}

TokenBucket::TokenBucket(RateLimit limits, std::chrono::seconds period) noexcept
    : rate_(limits.rate), scale_(static_cast<std::uint64_t>(std::chrono::nanoseconds(period).count())),
      capacity_(limits.burst * scale_), credit_(capacity_) {}

Clock::time_point TokenBucket::replenished_at(std::uint64_t missing) const noexcept {
    if (rate_ == 0) { return Clock::time_point::max(); }
    const auto ticks = static_cast<std::chrono::nanoseconds::rep>((missing + rate_ - 1) / rate_);
    return after(updated_, std::chrono::ceil<Clock::duration>(std::chrono::nanoseconds(ticks)));
}

void TokenBucket::refill(Clock::time_point now) noexcept {
    if (now <= updated_) { return; }
    if (credit_ == capacity_ || now >= replenished_at(capacity_ - credit_)) {
        credit_ = capacity_;
    } else {
        const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(now - updated_).count();
        credit_ += static_cast<std::uint64_t>(elapsed) * rate_;
    }
    updated_ = now;
}

bool TokenBucket::available(Clock::time_point now, std::size_t cost) noexcept {
    refill(now);
    return cost <= credit_ / scale_;
}

void TokenBucket::consume(std::size_t cost) noexcept {
    credit_ -= cost * scale_;
}

void TokenBucket::refund() noexcept {
    credit_ = std::min(capacity_, credit_ + scale_);
}

bool TokenBucket::admit(Clock::time_point now, std::size_t cost) noexcept {
    if (!available(now, cost)) { return false; }
    consume(cost);
    return true;
}

Clock::time_point TokenBucket::ready_at(Clock::time_point now) noexcept {
    if (available(now)) { return now; }
    return replenished_at(scale_ - credit_);
}

Clock::time_point TokenBucket::full_at() const noexcept {
    return credit_ == capacity_ ? Clock::time_point::min() : replenished_at(capacity_ - credit_);
}

FrameLimiter::FrameLimiter(std::uint32_t max_per_second, std::optional<std::uint32_t> burst) noexcept
    : budget_({max_per_second, burst.value_or(std::min(max_per_second, 1024U))}) {}

void FrameDeadline::observe(Clock::time_point read_at, std::chrono::seconds timeout) noexcept {
    if (partial_ == Clock::time_point::max()) { partial_ = after(read_at, timeout); }
}

void FrameDeadline::decoded(Clock::time_point started, Clock::time_point completed, bool in_progress,
                            bool discarding, std::chrono::seconds discard_timeout) noexcept {
    if (completed >= next()) { return; }
    if (!in_progress) { partial_ = Clock::time_point::max(); }
    if (!discarding) { discard_ = Clock::time_point::max(); }
    else if (discard_ == Clock::time_point::max()) { discard_ = after(started, discard_timeout); }
}

Clock::time_point FrameDeadline::next() const noexcept {
    return std::min(partial_, discard_);
}

} // namespace dc24h::security
