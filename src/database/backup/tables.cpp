#include "internal.hpp"

namespace dc24h::database::backup_detail {

[[noreturn]] void refuse() { throw std::runtime_error("Database backup refused"); }

void require_current(Connection& connection) {
    if (migration_catalog().size() != backup_schema_version) { throw MigrationError(MigrationErrorKind::history); }
    const auto status = inspect_migrations(connection);
    if (status.dirty) { throw MigrationError(MigrationErrorKind::dirty); }
    if (status.current_version != backup_schema_version || status.latest_version != backup_schema_version || status.pending != 0) {
        throw MigrationError(MigrationErrorKind::history);
    }
    // The read view and restore's empty-table locks require transactional tables.
    for (const auto& table : tables) {
        if (connection.scalar("SELECT ENGINE FROM information_schema.TABLES "
                "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=?", {std::string(table.name)}) != "InnoDB") {
            throw MigrationError(MigrationErrorKind::history);
        }
    }
}

std::uint64_t count_rows(Connection& connection, const Table& table) {
    const auto value = connection.scalar(std::string("SELECT COUNT(*) FROM ") + std::string(table.name));
    if (!value) { throw Error(ErrorKind::result_shape, Operation::fetch); }
    std::uint64_t count{};
    const auto* end = value->data() + value->size();
    const auto [stop, error] = std::from_chars(value->data(), end, count);
    if (error != std::errc{} || stop != end || count > max_backup_rows) { throw Error(ErrorKind::limit, Operation::fetch); }
    return count;
}

namespace {
std::string select_sql(const Table& table) {
    std::string sql = "SELECT ";
    for (std::size_t i = 0; i < table.count; ++i) {
        if (i != 0) { sql += ','; }
        sql += table.columns[i].name;
    }
    sql += " FROM ";
    sql += table.name;
    sql += " ORDER BY ";
    sql += table.order_by;
    sql += " LIMIT 256 OFFSET ?";
    return sql;
}
} // namespace

std::vector<Row> read_rows(Connection& connection, const Table& table, std::uint64_t expected) {
    const auto sql = select_sql(table);
    std::vector<Row> rows;
    rows.reserve(static_cast<std::size_t>(expected));
    const QueryLimits limits{256, table.count, max_cell_bytes, 4u * 1024u * 1024u};
    for (std::uint64_t offset = 0; offset < expected; offset += 256) {
        const auto page = connection.query(sql, Parameters{static_cast<std::int64_t>(offset)}, limits);
        if (page.columns.size() != table.count || page.rows.size() > 256) { throw Error(ErrorKind::result_shape, Operation::fetch); }
        for (std::size_t column = 0; column < table.count; ++column) {
            if (page.columns[column] != table.columns[column].name) { throw Error(ErrorKind::result_shape, Operation::fetch); }
        }
        for (const auto& row : page.rows) {
            if (row.size() != table.count) { throw Error(ErrorKind::result_shape, Operation::fetch); }
            rows.push_back(row);
        }
        if (page.rows.size() < 256) { break; }
    }
    if (rows.size() != expected) { throw Error(ErrorKind::result_shape, Operation::fetch); }
    return rows;
}

} // namespace dc24h::database::backup_detail
