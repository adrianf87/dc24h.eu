#include "dc24h/database/polling.hpp"

#include <windows.h>

#include <chrono>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>

namespace {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

std::uint64_t thread_cpu_ms() {
    FILETIME creation{}, exit{}, kernel{}, user{};
    if (!GetThreadTimes(GetCurrentThread(), &creation, &exit, &kernel, &user)) {
        throw std::runtime_error("Cannot sample CPU time for the test thread");
    }
    const auto ticks = [](FILETIME time) {
        return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
    };
    return (ticks(kernel) + ticks(user)) / 10'000;
}

void idle_wait() {
    const std::stop_source source;
    const auto cpu_before = thread_cpu_ms();
    const auto started = Clock::now();
    dc24h::database::wait_between_policy_reads(source.get_token());
    const auto cpu_ms = thread_cpu_ms() - cpu_before;
    if (Clock::now() - started < 900ms) { throw std::runtime_error("Policy wait ended early"); }
    if (cpu_ms >= 400) {
        throw std::runtime_error("Policy wait consumed " + std::to_string(cpu_ms) + " ms of CPU time");
    }
}

void cancel_wait() {
    std::stop_source source;
    const auto started = Clock::now();
    std::jthread stopper([&] {
        std::this_thread::sleep_for(50ms);
        source.request_stop();
    });
    dc24h::database::wait_between_policy_reads(source.get_token());
    if (!source.stop_requested() || Clock::now() - started >= 900ms) {
        throw std::runtime_error("Policy wait did not wake promptly on shutdown");
    }
}
}

int main() {
    try {
        idle_wait();
        cancel_wait();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
