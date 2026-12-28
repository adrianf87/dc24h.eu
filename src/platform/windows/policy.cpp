#include "policy.hpp"
#include "dc24h/accounts/adc_authentication.hpp"
#include "dc24h/bans/repository.hpp"

#include <utility>

namespace dc24h::windows {
PolicyUpdates::PolicyUpdates(const Settings& settings) {
    if (!settings.database.enabled) { return; }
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
                auto next = bans::Repository(db).load(bans::Directory::now());
                if (!previous || *next != *previous) {
                    std::lock_guard lock(mutex);
                    bans = previous = std::move(next);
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
                if (current && !degraded) {
                    std::lock_guard lock(mutex);
                    accounts.emplace();
                    degraded = true;
                }
            }
        }
    });
}

void PolicyUpdates::apply(adc::LoginHub& hub) {
    std::unique_lock lock(mutex);
    auto next = std::move(bans);
    auto policy = std::exchange(accounts, std::nullopt);
    lock.unlock();
    if (next) { hub.replace_bans(std::move(next)); }
    if (policy) { hub.replace_authentication(std::move(*policy)); }
}
} // namespace dc24h::windows
