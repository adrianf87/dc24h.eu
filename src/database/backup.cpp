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
    std::uint32_t archive_version{};
    const auto stored = parse_body(body,archive_version);
    detail::SchemaLock lock(connection);
    require_current(connection);
    auto transaction = connection.transaction();
    const auto rows = insert_rows(connection, stored,archive_version);
    transaction.commit();
    lock.release();
    return BackupReport{body.size() + 32, rows};
}

} // namespace dc24h::database
