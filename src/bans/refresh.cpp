#include "dc24h/bans/refresh.hpp"
#include "dc24h/bans/plans.hpp"

namespace dc24h::bans {

RefreshResult refresh(const database::Options& options) {
    RefreshResult result;
    try {
        database::Connection reader(options);
        result.reachable = true;
        const auto now = Directory::now();
        try {
            if (Plans(reader).activate_due(now)) { result.scheduler_succeeded = true; }
            else { result.scheduler_succeeded.reset(); }
        } catch (...) {
            // Loading active bans is still useful if the statement or plan was invalid.
        }
        result.directory = Repository(reader).load(now);
    } catch (const database::Error& error) {
        if (error.kind() == database::ErrorKind::connection) { result.reachable = false; }
    } catch (...) {}
    return result;
}

} // namespace dc24h::bans
