#include "internal.hpp"

namespace dc24h::database::backup_detail {

namespace {
std::string insert_sql(const Table& table) {
    std::string sql = "INSERT INTO ";
    sql += table.name;
    sql += " (";
    for (std::size_t i = 0; i < table.count; ++i) {
        if (i != 0) { sql += ','; }
        sql += table.columns[i].name;
    }
    sql += ") VALUES (";
    for (std::size_t i = 0; i < table.count; ++i) {
        if (i != 0) { sql += ','; }
        sql += '?';
    }
    sql += ')';
    return sql;
}

void verify_history(const std::vector<Row>& live, const std::vector<Row>& stored) {
    if (live.size() < stored.size()) { refuse(); }
    for (std::size_t row = 0; row < stored.size(); ++row) {
        if (live[row].size() != stored[row].size()) { refuse(); }
        for (std::size_t column = 0; column < live[row].size(); ++column) {
            // The archive and destination can have applied the same migration at different times.
            if (column != 3 && live[row][column] != stored[row][column]) { refuse(); }
        }
    }
}
void insert_row(Connection& connection, const Table& table, const std::string& sql, const Row& row) {
    Parameters parameters;
    parameters.reserve(table.count);
    for (std::size_t column = 0; column < table.count; ++column) {
        const auto& cell = row[column];
        if (!cell) { parameters.emplace_back(nullptr); }
        else if (table.columns[column].binary) { parameters.emplace_back(Bytes(cell->begin(), cell->end())); }
        else { parameters.emplace_back(*cell); }
    }
    if (connection.execute_prepared(sql, parameters).affected_rows != 1) { throw Error(ErrorKind::statement, Operation::execute); }
}
} // namespace

std::uint64_t insert_rows(Connection& connection, const std::vector<std::vector<Row>>& stored) {
    std::uint64_t inserted = 0;
    for (std::size_t index = 0; index < std::size(tables); ++index) {
        const auto& table = tables[index];
        if (!table.application) {
            const auto live = read_rows(connection, table, count_rows(connection, table));
            verify_history(live, stored[index]);
            continue;
        }
        // On an empty InnoDB table this locking read holds the insertion gap
        // until commit, including against writers that do not use SchemaLock.
        const auto existing = connection.query(
            std::string("SELECT 1 FROM ") + std::string(table.name) + " LIMIT 1 FOR UPDATE");
        if (!existing.rows.empty()) { refuse(); }
    }
    const bool legacy = stored.size() < pre_moderation_table_count;
    const auto kick_sql = insert_sql(kick_table);
    for (std::size_t index = 0; index < stored.size(); ++index) {
        const auto& table = tables[index];
        if (!table.application) { continue; }
        const auto sql = insert_sql(table);
        for (const auto& row : stored[index]) {
            if (legacy && table.name == "dc24h_audit_events" && row[2] == "users.kick") {
                if (stored.front().size() < 12 || row[4] != "session") { refuse(); }
                insert_row(connection, kick_table, kick_sql, {row[0], row[1], row[3], row[5], row[6]});
            } else {
                insert_row(connection, table, sql, row);
            }
            ++inserted;
        }
    }
    return inserted;
}

} // namespace dc24h::database::backup_detail
