#include "internal.hpp"
#include "dc24h/bans/refresh.hpp"
#include "dc24h/database/polling.hpp"

namespace dc24h::main_detail {

using dc24h::logging::JsonCategory;

std::jthread start_ban_refresh(dc24h::logging::Logger& logger, dc24h::network::TcpServer& network,
    const dc24h::database::Options& database_options, DatabaseStatus& database_status,
    std::shared_ptr<const dc24h::bans::Directory>& initial_bans, const std::stop_token& stopping) {
    return std::jthread([&logger, &network, &database_options, &database_status,
                         previous = std::move(initial_bans), stop = stopping]() mutable {
        bool degraded = false;
        while (!stop.stop_requested()) {
            auto result = dc24h::bans::refresh(database_options);
            if (stop.stop_requested()) { break; }
            const bool refreshed = bool(result.directory);
            if (refreshed && (!previous || *result.directory != *previous)) {
                network.publish_bans(result.directory);
                previous = std::move(result.directory);
            }
            const auto changed = database_status.publish(result.reachable, result.scheduler_succeeded);
            if (changed.reachability) {
                if (result.reachable) {
                    logger.info("Database connection recovered");
                    logger.event_json(JsonCategory::hub, "database_recovered");
                } else {
                    logger.warning("Database connection unavailable");
                    logger.event_json(JsonCategory::hub, "database_unavailable");
                }
            }
            if (changed.scheduler) {
                if (result.scheduler_succeeded == true) {
                    logger.info("Ban scheduler recovered");
                    logger.event_json(JsonCategory::hub, "ban_scheduler_recovered");
                } else {
                    logger.warning("Ban scheduler unavailable");
                    logger.event_json(JsonCategory::hub, "ban_scheduler_unavailable");
                }
            }
            network.note_ban_refresh(refreshed);
            if (degraded == refreshed) {
                if (refreshed) {
                    logger.info("Ban policy refresh recovered");
                    logger.event_json(JsonCategory::hub, "ban_refresh_recovered");
                } else {
                    logger.warning("Ban policy refresh unavailable; retaining last complete policy");
                    logger.event_json(JsonCategory::hub, "ban_refresh_unavailable");
                }
                degraded = !refreshed;
            }
            dc24h::database::wait_between_policy_reads(stop);
        }
    });
}

std::jthread start_account_refresh(dc24h::logging::Logger& logger, dc24h::network::TcpServer& network,
    const dc24h::database::Options& database_options, DatabaseStatus& database_status,
    std::shared_ptr<const dc24h::accounts::AdcAuthenticationDirectory> initial, std::stop_token stopping) {
    return std::jthread([&logger, &network, &database_options, &database_status,
                         current = std::move(initial), stopping]() mutable {
        bool degraded = false;
        while (!stopping.stop_requested()) {
            try {
                dc24h::database::Connection reader(database_options);
                auto next = current->reload(reader);
                if (stopping.stop_requested()) { break; }
                const bool changed = bool(next);
                if (changed) { current = std::move(next); }
                if (changed || degraded) { network.publish_authentication(current); }
                database_status.note_account_refresh(true);
                if (degraded) {
                    logger.info("ADC account policy refresh recovered");
                    logger.event_json(JsonCategory::hub, "account_refresh_recovered");
                    degraded = false;
                }
            } catch (...) {
                if (stopping.stop_requested()) { break; }
                if (!degraded) {
                    network.publish_authentication({});
                    logger.warning("ADC account policy refresh unavailable; suspending registered access");
                    logger.event_json(JsonCategory::hub, "account_refresh_unavailable");
                    degraded = true;
                }
                database_status.note_account_refresh(false);
            }
            dc24h::database::wait_between_policy_reads(stopping);
        }
    });
}

} // namespace dc24h::main_detail
