#include "backup/destination.hpp"

namespace dc24h::database {
using namespace backup_detail;
namespace {
constexpr std::size_t archive_digest_bytes = 32;
}

BackupVerification verify_backup(const std::string& path) {
    const auto body = read_private_backup(path);
    const auto stored = parse_body(body);
    const auto& history = stored.front();
    const auto catalog = migration_catalog();
    if (history.empty() || history.size() > catalog.size()) { throw MigrationError(MigrationErrorKind::history); }
    for (std::size_t i = 0; i < history.size(); ++i) {
        const auto& row = history[i];
        const auto& entry = catalog[i];
        if (row[0] != std::to_string(entry.version) || row[1] != entry.name ||
            row[2] != entry.checksum || row[4] != "applied") {
            throw MigrationError(MigrationErrorKind::history);
        }
    }
    std::uint64_t application_rows = 0;
    for (std::size_t i = 0; i < stored.size(); ++i) {
        if (tables[i].application) { application_rows += stored[i].size(); }
    }
    return {catalog[history.size() - 1].version, body.size() + archive_digest_bytes, application_rows};
}

BackupReport backup(Connection& connection, const std::string& path) {
    if (connection.in_transaction()) { throw Error(ErrorKind::transaction, Operation::begin); }
    const detail::OperationBudget budget(connection);
    detail::SchemaLock lock(connection);
    require_current(connection);
    Destination destination(path);
    auto transaction = connection.transaction(Snapshot::consistent);
    const auto rows = write_tables(destination, connection);
    destination.finish();
    transaction.rollback();
    lock.release();
    const auto bytes = destination.written;
    destination.publish();
    return BackupReport{bytes, rows};
}

BackupReport restore(Connection& connection, const std::string& path) {
    if (connection.in_transaction()) { throw Error(ErrorKind::transaction, Operation::begin); }
    const detail::OperationBudget budget(connection);
    const auto body = read_private_backup(path);
    const auto stored = parse_body(body);
    detail::SchemaLock lock(connection);
    require_current(connection);
    auto transaction = connection.transaction(Snapshot::repeatable_read);
    const auto rows = insert_rows(connection, stored);
    transaction.commit();
    // The commit is confirmed. Scope exit still releases the lock and
    // discards the session if release fails, without reporting a failed restore.
    return BackupReport{body.size() + archive_digest_bytes, rows};
}

} // namespace dc24h::database
