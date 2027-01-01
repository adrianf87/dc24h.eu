#pragma once

#include <chrono>
#include <semaphore>
#include <stop_token>

namespace dc24h::database {

inline void wait_between_policy_reads(std::stop_token stop) noexcept {
    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() + std::chrono::seconds(1);
    std::binary_semaphore wake{0};
    const std::stop_callback on_stop(stop, [&] { wake.release(); });
    // Timed acquisition may fail spuriously. Keep the poll cadence in that case.
    while (!wake.try_acquire_until(deadline) && Clock::now() < deadline) {}
}

} // namespace dc24h::database
