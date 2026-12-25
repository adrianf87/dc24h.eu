#include "impl.hpp"

namespace dc24h::database::connection_detail {

std::uint64_t thread_identity() noexcept {
    static std::atomic<std::uint64_t> next{0};
    thread_local const auto identity = next.fetch_add(1, std::memory_order_relaxed);
    return identity;
}

} // namespace dc24h::database::connection_detail

namespace dc24h::database {
using namespace connection_detail;

void Connection::Impl::retire() noexcept {
    if (handle) { close_session(std::exchange(handle, nullptr)); }
    transaction_active = transaction_failed = false;
}
void Connection::Impl::check_owner(Operation operation) const {
    // Check immutable ownership before touching owner-thread mutable state.
    if (owner != thread_identity()) { throw Error(ErrorKind::wrong_thread, operation); }
}
void Connection::Impl::check(Operation operation, bool allow_failed) {
    check_owner(operation);
    if (retire_requested.load() || options.shutdown.stop_requested()) { retire(); }
    if (!handle) { throw Error(ErrorKind::connection, operation); }
    if (transaction_failed && !allow_failed) { throw Error(ErrorKind::transaction, operation); }
}
[[noreturn]] void Connection::Impl::connection_lost(Operation operation, bool started) {
    retire();
    throw Error(ErrorKind::connection, operation, CR_SERVER_LOST, started && uncertain(operation));
}
void Connection::Impl::check_progress(Operation operation, bool started) {
    if (!handle || retire_requested.load() || options.shutdown.stop_requested() || Clock::now() >= deadline) {
        connection_lost(operation, started);
    }
}

DeferredShape Connection::Impl::deferred(std::string_view sql) const noexcept {
    unsigned int status{};
    if (mariadb_get_infov(handle, MARIADB_CONNECTION_SERVER_STATUS, &status) != 0) {
        return DeferredShape::unknown;
    }
    return deferred_shape(sql, !(status & SERVER_STATUS_NO_BACKSLASH_ESCAPES));
}
void Connection::Impl::after(Operation operation) {
    check_progress(operation, true);
    unsigned int status{};
    // A status check after execute/fetch/commit can fail once SQL has already
    // been accepted. Keep that uncertainty instead of a known service failure.
    const bool unknown = uncertain(operation);
    if (mariadb_get_infov(handle, MARIADB_CONNECTION_SERVER_STATUS, &status) != 0) {
        retire(); throw Error(ErrorKind::connection, operation, 0, unknown);
    }
    if (!(status & SERVER_STATUS_AUTOCOMMIT) || bool(status & SERVER_STATUS_IN_TRANS) != transaction_active) {
        retire(); throw Error(ErrorKind::transaction, operation, 0, unknown);
    }
}
void Connection::Impl::failure(ErrorKind kind) noexcept {
    if (!handle) { return; }
    if (kind == ErrorKind::connection || retire_requested.load()) { retire();return; }
    // Even a result-shape/allocation error may follow successful SQL. Do
    // not retain an unowned transaction or disabled autocommit session.
    unsigned int status{};
    if (mariadb_get_infov(handle, MARIADB_CONNECTION_SERVER_STATUS, &status) != 0 ||
        !(status & SERVER_STATUS_AUTOCOMMIT) || (!transaction_active && (status & SERVER_STATUS_IN_TRANS))) {
        retire();return;
    }
    if (transaction_active) { transaction_failed = true; }
}

void Connection::Impl::control(std::string_view sql, Operation operation) {
    if (call<int>(operation, mysql_real_query_start, mysql_real_query_cont,
            handle, sql.data(), static_cast<unsigned long>(sql.size())) != 0) {
        throw native_error(mysql_errno(handle), mysql_sqlstate(handle), operation);
    }
}

} // namespace dc24h::database

