#pragma once

#include "dc24h/core/termination_signals.hpp"
#include "dc24h/logging/stderr_sink.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <stop_token>
#include <thread>

namespace dc24h::core {

class ShutdownController final {
public:
    // The supervisor allows 15 s and systemd allows 20 s for the service.
    static constexpr std::chrono::seconds shutdown_budget{12};

    ShutdownController();

    [[nodiscard]] std::stop_token termination() const noexcept { return termination_.get_token(); }
    // Zero until requested, positive for a signal and negative for a waiter failure.
    [[nodiscard]] int signal() const noexcept { return signal_.load(); }

    // Arm once per hub shutdown. A process signal keeps the earliest deadline
    // in force across cleanup, including any interrupted restart.
    void begin_shutdown() noexcept;
    void finish_cycle() noexcept;
    void phase(const char* name) noexcept { phase_.store(name); } // Static diagnostic label.

private:
    using Clock = std::chrono::steady_clock;
    void watch(std::stop_token stop);
    void wait_for_signal(std::stop_token stop) noexcept;

    TerminationSignals signals_;
    std::stop_source termination_;
    std::atomic<int> signal_{0};
    std::atomic<const char*> phase_{"configuration"};
    std::mutex mutex_;
    std::condition_variable_any wake_;
    Clock::time_point deadline_{Clock::time_point::max()};
    logging::StderrSink emergency_{false};
    std::jthread watchdog_;
    std::jthread signal_thread_;
};

} // namespace dc24h::core
