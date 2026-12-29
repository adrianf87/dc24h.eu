#include "internal.hpp"
#include "dc24h/bans/plans.hpp"

namespace dc24h::main_detail {

using dc24h::logging::JsonCategory;

namespace {
void wait_for_refresh(const std::stop_token& stop) {
    for (unsigned i = 0; i < 10 && !stop.stop_requested(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}
} // namespace

std::jthread start_ban_refresh(dc24h::logging::Logger& logger, dc24h::network::TcpServer& network,
    const dc24h::database::Options& database_options, std::atomic<bool>& database_reachable,
    std::shared_ptr<const dc24h::bans::Directory>& initial_bans, const std::stop_token& stopping) {
    return std::jthread([&logger, &network, &database_options, &database_reachable, previous=std::move(initial_bans), stop=stopping]() mutable {
        bool degraded=false;
        while (!stop.stop_requested()) {
            bool reachable = false;
            const auto refresh = [&] {
                try {
                    dc24h::database::Connection reader(database_options);
                    reachable = true;
                    const auto now = dc24h::bans::Directory::now();
                    try { dc24h::bans::Plans(reader).activate_due(now); } catch (...) {}
                    auto next = dc24h::bans::Repository(reader).load(now);
                    if (stop.stop_requested()) { return false; }
                    if (!previous || *next != *previous) {
                        network.publish_bans(next);
                        previous = std::move(next);
                    }
                    return true;
                } catch (const dc24h::database::Error& error) {
                    if (error.kind() == dc24h::database::ErrorKind::connection) { reachable = false; }
                } catch (...) {}
                return false;
            };
            const bool refreshed = refresh();
            if (stop.stop_requested()) { break; }
            if (database_reachable.exchange(reachable) != reachable) {
                if (reachable) {
                    logger.info("Database connection recovered");
                    logger.event_json(JsonCategory::hub, "database_recovered");
                } else {
                    logger.warning("Database connection unavailable");
                    logger.event_json(JsonCategory::hub, "database_unavailable");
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
            wait_for_refresh(stop);
        }
    });
}

std::jthread start_account_refresh(dc24h::logging::Logger& logger, dc24h::network::TcpServer& network,
    const dc24h::database::Options& database_options,
    std::shared_ptr<const dc24h::accounts::AdcAuthenticationDirectory> initial, std::stop_token stopping) {
    return std::jthread([&logger, &network, &database_options, current = std::move(initial), stopping]() mutable {
        bool degraded = false;
        while (!stopping.stop_requested()) {
            try {
                dc24h::database::Connection reader(database_options);
                auto next = current->reload(reader);
                if (stopping.stop_requested()) { break; }
                const bool changed = bool(next);
                if (changed) { current = std::move(next); }
                if (changed || degraded) { network.publish_authentication(current); }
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
            }
            wait_for_refresh(stopping);
        }
    });
}

} // namespace dc24h::main_detail
