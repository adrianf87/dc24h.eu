#include "policy.hpp"
#include "dc24h/accounts/adc_authentication.hpp"
#include "dc24h/bans/repository.hpp"
#include "dc24h/bans/plans.hpp"

#include <utility>

namespace dc24h::windows {
namespace {
void wait_for_refresh(std::stop_token stop) {
    for (int i = 0; i < 10 && !stop.stop_requested(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}
} // namespace

PolicyUpdates::PolicyUpdates(const Settings& settings, logging::Logger& logger) {
    if (!settings.database.enabled) { return; }
    if (settings.database_checked_at) {
        database_observation = api::DatabaseObservation{true, *settings.database_checked_at};
    }
    telemetry.enabled = true;
    telemetry.last_success_at = bans::Directory::now();
    ban_worker = std::jthread([this, &logger, options = settings.database, previous = settings.login.bans]
        (std::stop_token stop) mutable {
        options.shutdown = stop;
        while (!stop.stop_requested()) {
            bool reachable = false;
            std::shared_ptr<const bans::Directory> next;
            const auto now = bans::Directory::now();
            try {
                database::Connection db(options);
                reachable = true;
                try { bans::Plans(db).activate_due(now); } catch (...) {}
                next = bans::Repository(db).load(now);
            } catch (const database::Error& error) {
                if (error.kind() == database::ErrorKind::connection) { reachable = false; }
            } catch (...) {}
            if (stop.stop_requested()) { break; }

            const bool degraded = !next;
            bool reachability_changed{}, ban_state_changed{};
            {
                std::lock_guard lock(mutex);
                reachability_changed = database_observation && database_observation->reachable != reachable;
                database_observation = api::DatabaseObservation{reachable, std::chrono::system_clock::now()};
                ban_state_changed = std::exchange(telemetry.degraded, degraded) != degraded;
                if (next) {
                    chat::add_saturating(telemetry.reads, 1);
                    telemetry.last_success_at = now;
                    if (!previous || *next != *previous) { bans = previous = std::move(next); }
                } else {
                    chat::add_saturating(telemetry.failures, 1);
                }
            }
            if (reachability_changed) {
                if (reachable) { logger.info("Database connection recovered"); }
                else { logger.warning("Database connection unavailable"); }
                logger.event_json(logging::JsonCategory::hub, reachable ? "database_recovered" : "database_unavailable");
            }
            if (ban_state_changed) {
                if (degraded) { logger.warning("Ban policy refresh unavailable; retaining last complete policy"); }
                else { logger.info("Ban policy refresh recovered"); }
                logger.event_json(logging::JsonCategory::hub, degraded ? "ban_refresh_unavailable" : "ban_refresh_recovered");
            }
            wait_for_refresh(stop);
        }
    });

    auto directory = std::dynamic_pointer_cast<const accounts::AdcAuthenticationDirectory>(settings.login.authentication);
    if (!directory) { return; }
    account_worker = std::jthread([this, &logger, options = settings.database, current = std::move(directory)]
        (std::stop_token stop) mutable {
        options.shutdown = stop;
        bool degraded = false;
        while (!stop.stop_requested()) {
            try {
                database::Connection db(options);
                auto next = current->reload(db);
                if (stop.stop_requested()) { break; }
                const bool changed = bool(next);
                if (next) { current = std::move(next); }
                if (changed || degraded) {
                    std::lock_guard lock(mutex);
                    accounts = current;
                }
                if (std::exchange(degraded, false)) {
                    logger.info("ADC account policy refresh recovered");
                    logger.event_json(logging::JsonCategory::hub, "account_refresh_recovered");
                }
            } catch (...) {
                if (stop.stop_requested()) { break; }
                if (!std::exchange(degraded, true)) {
                    {
                        std::lock_guard lock(mutex);
                        accounts.emplace();
                    }
                    logger.warning("ADC account policy refresh unavailable; suspending registered access");
                    logger.event_json(logging::JsonCategory::hub, "account_refresh_unavailable");
                }
            }
            wait_for_refresh(stop);
        }
    });
}

PolicyUpdates::Snapshot PolicyUpdates::apply(adc::LoginHub& hub) {
    std::unique_lock lock(mutex);
    auto next = std::move(bans);
    auto policy = std::exchange(accounts, std::nullopt);
    lock.unlock();
    if (next) {
        const auto closed = hub.replace_bans(std::move(next));
        std::lock_guard update(mutex);
        chat::add_saturating(telemetry.applied, 1);
        chat::add_saturating(telemetry.sessions_closed, closed);
    }
    if (policy) { hub.replace_authentication(std::move(*policy)); }
    std::lock_guard read(mutex);
    return {telemetry, database_observation};
}
} // namespace dc24h::windows
