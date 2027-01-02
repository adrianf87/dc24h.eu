#include "policy.hpp"
#include "dc24h/accounts/adc_authentication.hpp"
#include "dc24h/bans/refresh.hpp"
#include "dc24h/database/polling.hpp"

#include <utility>

namespace dc24h::windows {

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
            auto result = bans::refresh(options);
            if (stop.stop_requested()) { break; }

            const bool degraded = !result.directory;
            api::DatabaseObservation::Change changed{};
            bool ban_state_changed{};
            {
                std::lock_guard lock(mutex);
                const auto now = std::chrono::system_clock::now();
                if (!database_observation) { database_observation = api::DatabaseObservation{result.reachable, now}; }
                changed = database_observation->record(result.reachable, result.scheduler_succeeded, now);
                ban_state_changed = std::exchange(telemetry.degraded, degraded) != degraded;
                if (result.directory) {
                    chat::add_saturating(telemetry.reads, 1);
                    telemetry.last_success_at = bans::Directory::now();
                    if (!previous || *result.directory != *previous) { bans = previous = std::move(result.directory); }
                } else {
                    chat::add_saturating(telemetry.failures, 1);
                }
            }
            if (changed.reachability) {
                if (result.reachable) { logger.info("Database connection recovered"); }
                else { logger.warning("Database connection unavailable"); }
                logger.event_json(logging::JsonCategory::hub, result.reachable ? "database_recovered" : "database_unavailable");
            }
            if (changed.scheduler) {
                const bool healthy = result.scheduler_succeeded == true;
                if (healthy) { logger.info("Ban scheduler recovered"); }
                else { logger.warning("Ban scheduler unavailable"); }
                logger.event_json(logging::JsonCategory::hub, healthy ? "ban_scheduler_recovered" : "ban_scheduler_unavailable");
            }
            if (ban_state_changed) {
                if (degraded) { logger.warning("Ban policy refresh unavailable; retaining last complete policy"); }
                else { logger.info("Ban policy refresh recovered"); }
                logger.event_json(logging::JsonCategory::hub, degraded ? "ban_refresh_unavailable" : "ban_refresh_recovered");
            }
            database::wait_between_policy_reads(stop);
        }
    });

    auto directory = std::dynamic_pointer_cast<const accounts::AdcAuthenticationDirectory>(settings.login.authentication);
    if (!directory) { return; }
    account_worker = std::jthread([this, &logger, options = settings.database, current = std::move(directory)]
        (std::stop_token stop) mutable {
        options.shutdown = stop;
        while (!stop.stop_requested()) {
            try {
                database::Connection db(options);
                auto next = current->reload(db);
                if (stop.stop_requested()) { break; }
                const bool changed = bool(next);
                if (next) { current = std::move(next); }
                bool recovered;
                {
                    std::lock_guard lock(mutex);
                    recovered = account_refresh.record(true, std::chrono::system_clock::now());
                    if (changed || recovered) { accounts = current; }
                }
                if (recovered) {
                    logger.info("ADC account policy refresh recovered");
                    logger.event_json(logging::JsonCategory::hub, "account_refresh_recovered");
                }
            } catch (...) {
                if (stop.stop_requested()) { break; }
                bool unavailable;
                {
                    std::lock_guard lock(mutex);
                    unavailable = account_refresh.record(false, std::chrono::system_clock::now());
                    if (unavailable) { accounts.emplace(); }
                }
                if (unavailable) {
                    logger.warning("ADC account policy refresh unavailable; suspending registered access");
                    logger.event_json(logging::JsonCategory::hub, "account_refresh_unavailable");
                }
            }
            database::wait_between_policy_reads(stop);
        }
    });
}

PolicyUpdates::Snapshot PolicyUpdates::apply(adc::LoginHub& hub) {
    std::unique_lock lock(mutex);
    auto next = std::move(bans);
    auto policy = std::exchange(accounts, std::nullopt);
    // Keep the observations associated with the updates taken by this iteration.
    Snapshot observed{telemetry, database_observation, account_refresh};
    lock.unlock();
    if (next) {
        const auto closed = hub.replace_bans(std::move(next));
        std::lock_guard update(mutex);
        chat::add_saturating(telemetry.applied, 1);
        chat::add_saturating(telemetry.sessions_closed, closed);
        observed.bans.applied = telemetry.applied;
        observed.bans.sessions_closed = telemetry.sessions_closed;
    }
    if (policy) { hub.replace_authentication(std::move(*policy)); }
    return observed;
}
} // namespace dc24h::windows
