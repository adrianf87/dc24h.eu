#pragma once

#ifdef _WIN32
#include "dc24h/platform/windows.hpp"
#else
#include <semaphore>
#endif

#include <chrono>
#include <stop_token>

namespace dc24h::database {

inline void wait_between_policy_reads(std::stop_token stop) noexcept {
    using Clock = std::chrono::steady_clock;
    constexpr auto interval = std::chrono::milliseconds(1000);
    const auto deadline = Clock::now() + interval;
#ifdef _WIN32
    // Avoid spinning in the MinGW timed semaphore.
    const windows::Handle wake(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (wake) {
        const std::stop_callback on_stop(stop, [&wake]() noexcept { (void)SetEvent(wake.get()); });
        if (WaitForSingleObject(wake.get(), static_cast<DWORD>(interval.count())) != WAIT_FAILED) { return; }
    }
    while (!stop.stop_requested() && Clock::now() < deadline) { Sleep(50); }
#else
    std::binary_semaphore wake{0};
    const std::stop_callback on_stop(stop, [&] { wake.release(); });
    // Timed acquisition may fail spuriously. Keep the poll cadence in that case.
    while (!wake.try_acquire_until(deadline) && Clock::now() < deadline) {}
#endif
}

} // namespace dc24h::database
