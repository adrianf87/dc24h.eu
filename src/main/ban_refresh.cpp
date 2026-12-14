#include "internal.hpp"

namespace dc24h::main_detail {

using dc24h::logging::JsonCategory;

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
                    auto next = dc24h::bans::Repository(reader).load(dc24h::bans::Directory::now());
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
            for(unsigned i=0;i<20&&!stop.stop_requested();++i){std::this_thread::sleep_for(std::chrono::milliseconds(100));}
        }
    });
}

} // namespace dc24h::main_detail
