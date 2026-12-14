#include "internal.hpp"

namespace dc24h::api::accounts_detail {
using namespace accounts;

std::int64_t stage4_now() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

Stage4Actor stage4_actor(database::Connection& connection, std::string_view digest, std::int64_t now, bool staff_only) {
    if (digest.size() != 64 || digest.find_first_not_of("0123456789abcdef") != std::string_view::npos) { bad(); }
    const auto result = connection.query(
        "SELECT a.id,a.revision,a.role FROM dc24h_sessions s JOIN dc24h_accounts a ON a.id=s.account_id "
        "JOIN dc24h_emails e ON e.account_id=a.id WHERE s.token=UNHEX(?) AND a.status='active' "
        "AND a.revision=s.revision AND e.verified_at IS NOT NULL AND s.seen_at<=? AND s.expires_at>?",
        {std::string(digest), now, now}, {1,3,32,128});
    if (result.rows.empty()) { throw HttpError{401,"unauthorized"}; }
    const auto& row = result.rows.front();
    if (!row[0] || !row[1] || !row[2]) { throw HttpError{503,"unavailable"}; }
    const auto role = parse_role(*row[2]);
    if (!role || !account_role(*role) || *role == Role::pinger ||
        (staff_only && *role != Role::owner && *role != Role::administrator)) {
        throw HttpError{403,"forbidden"};
    }
    return {{number(*row[0]), number(*row[1])}, *role};
}

std::string session_idle_seconds(database::Connection& connection) {
    const auto value = connection.scalar("SELECT session_idle_seconds FROM dc24h_webadmin_settings WHERE id=1");
    if (!value || number(*value) > max_session_idle_seconds) { throw HttpError{503,"unavailable"}; }
    return *value;
}

void set_session_idle_seconds(database::Connection& connection, std::uint64_t actor, std::string_view value) {
    const auto seconds = number(value);
    if (seconds > max_session_idle_seconds) { bad(); }
    audit::Repository audit(connection);
    audit.require_schema();
    auto transaction = connection.transaction();
    const auto previous = connection.scalar(
        "SELECT session_idle_seconds FROM dc24h_webadmin_settings WHERE id=1 FOR UPDATE");
    if (!previous) { throw HttpError{503,"unavailable"}; }
    if (number(*previous) != seconds) {
        const auto now = stage4_now();
        (void)connection.execute_prepared("UPDATE dc24h_webadmin_settings SET session_idle_seconds=? WHERE id=1", {seconds});
        // Expire existing sessions according to their last activity. Sessions
        // that already expired keep their deadline even when the limit rises.
        (void)connection.execute_prepared(
            "UPDATE dc24h_sessions SET expires_at=seen_at+? WHERE seen_at<=? AND expires_at>?",
            {seconds * 1000, now, now});
        audit.append_in_transaction("configuration.write", actor, "configuration", 1, now / 1000);
    }
    transaction.commit();
}

} // namespace dc24h::api::accounts_detail
