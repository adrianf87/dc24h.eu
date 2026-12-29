#include "impl.hpp"

#include <limits>

namespace dc24h::api {

std::string Server::Impl::status_response() {
    auto snapshot = status();
    snapshot.cpu_window_ms = 0;
    snapshot.cpu_delta_ms = 0;
    if (!snapshot.process_available) {
        previous_cpu.reset();
    } else {
        const auto now = Clock::now();
        const auto maximum = std::numeric_limits<std::uint64_t>::max();
        const auto total = snapshot.cpu_user_ms > maximum - snapshot.cpu_system_ms
            ? maximum
            : snapshot.cpu_user_ms + snapshot.cpu_system_ms;
        // Only published status samples establish the window shown in WebAdmin.
        if (!previous_cpu || now < previous_cpu->at || total < previous_cpu->total_ms) {
            previous_cpu = CpuObservation{now, total};
        } else {
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - previous_cpu->at).count();
            if (elapsed > 0) {
                snapshot.cpu_window_ms = static_cast<std::uint64_t>(elapsed);
                snapshot.cpu_delta_ms = total - previous_cpu->total_ms;
                previous_cpu = CpuObservation{now, total};
            }
        }
    }
    return response(200, status_json(snapshot, &counters));
}

} // namespace dc24h::api
