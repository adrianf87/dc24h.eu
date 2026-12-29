#include "policy.hpp"
#include "dc24h/accounts/adc_authentication.hpp"
#include "dc24h/bans/repository.hpp"

#include <utility>

namespace dc24h::windows {
PolicyUpdates::PolicyUpdates(const Settings& settings) {
    if (!settings.database.enabled) { return; }
    telemetry.enabled = true;
    telemetry.last_success_at = bans::Directory::now();
    using Directory = accounts::AdcAuthenticationDirectory;
    worker = std::jthread([this, options = settings.database, previous = settings.login.bans,
        current = std::dynamic_pointer_cast<const Directory>(settings.login.authentication)]
        (std::stop_token stop) mutable {
        options.shutdown = stop;
        bool degraded = false;
        while (!stop.stop_requested()) {
            for (int i = 0; i < 10; ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                if (stop.stop_requested()) { return; }
            }
            try {
                database::Connection db(options);
                const auto now = bans::Directory::now();
                auto next = bans::Repository(db).load(now);
                const bool changed = !previous || *next != *previous;
                {
                    std::lock_guard lock(mutex);
                    ++telemetry.reads;
                    telemetry.last_success_at = now;
                    telemetry.degraded = false;
                    if (changed) { bans = previous = std::move(next); }
                }
                if (current) {
                    auto updated = current->reload(db);
                    if (updated || degraded) {
                        if (updated) { current = std::move(updated); }
                        std::lock_guard lock(mutex);
                        accounts = current;
                        degraded = false;
                    }
                }
            } catch (const std::exception&) {
                // Keep the last ban set and suspend authenticated access until
                // the entire directory can be revalidated on a new connection.
                std::lock_guard lock(mutex);
                ++telemetry.failures;
                telemetry.degraded = true;
                if (current && !degraded) {
                    accounts.emplace();
                    degraded = true;
                }
            }
        }
    });
}

bans::RefreshStatistics PolicyUpdates::apply(adc::LoginHub& hub) {
    std::unique_lock lock(mutex);
    auto next = std::move(bans);
    auto policy = std::exchange(accounts, std::nullopt);
    lock.unlock();
    if (next) {
        const auto closed = hub.replace_bans(std::move(next));
        std::lock_guard update(mutex);
        ++telemetry.applied;
        telemetry.sessions_closed += closed;
    }
    if (policy) { hub.replace_authentication(std::move(*policy)); }
    std::lock_guard read(mutex);
    return telemetry;
}
} // namespace dc24h::windows
