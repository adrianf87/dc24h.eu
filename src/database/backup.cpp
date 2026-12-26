#include "backup/destination.hpp"

namespace dc24h::database {
using namespace backup_detail;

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
    destination.commit = true;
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
    return BackupReport{body.size() + 32, rows};
}

} // namespace dc24h::database
