#include "dc24h/core/shutdown_controller.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>

namespace dc24h::core {

ShutdownController::ShutdownController()
    : watchdog_([this](std::stop_token stop) { watch(stop); }),
      signal_thread_([this](std::stop_token stop) { wait_for_signal(stop); }) {}

void ShutdownController::begin_shutdown() noexcept {
    const std::lock_guard lock(mutex_);
    if (deadline_ == Clock::time_point::max()) {
        deadline_ = Clock::now() + shutdown_budget;
        wake_.notify_one();
    }
}

void ShutdownController::finish_cycle() noexcept {
    const std::lock_guard lock(mutex_);
    if (signal_.load() == 0) {
        deadline_ = Clock::time_point::max();
        wake_.notify_one();
    }
}

void ShutdownController::wait_for_signal(std::stop_token stop) noexcept {
    try {
        const auto received = signals_.wait(stop);
        if (!received) { return; }
        signal_.store(*received);
    } catch (...) {
        signal_.store(-1);
    }
    begin_shutdown();
    termination_.request_stop();
}

void ShutdownController::watch(std::stop_token stop) {
    const std::stop_callback wake_on_cancel(stop, [this] {
        const std::lock_guard lock(mutex_);
        wake_.notify_one();
    });
    std::unique_lock lock(mutex_);
    for (;;) {
        wake_.wait(lock, [&] { return stop.stop_requested() || deadline_ != Clock::time_point::max(); });
        if (stop.stop_requested()) { return; }
        const auto now = Clock::now();
        if (now >= deadline_) { break; }

        // GCC 11's ThreadSanitizer misses the mutex release in pthread_cond_clockwait.
        // Only an armed watchdog needs periodic checks. Sleep outside the lock.
        const auto next_check = std::min(deadline_, now + std::chrono::milliseconds(50));
        lock.unlock();
        std::this_thread::sleep_until(next_check);
        lock.lock();
    }
    lock.unlock();
    char message[160];
    const int length = std::snprintf(message, sizeof(message), "Shutdown deadline exceeded in %s\n", phase_.load());
    if (length > 0 && static_cast<std::size_t>(length) < sizeof(message)) {
        emergency_.write_best_effort({message, static_cast<std::size_t>(length)});
    }
    // A blocked filesystem, resolver or library call may never return.
    // Only the owning threads can release their C++ objects safely.
    std::_Exit(EXIT_FAILURE);
}

} // namespace dc24h::core
