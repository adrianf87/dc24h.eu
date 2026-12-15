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

void same_rows(const std::vector<Row>& live, const std::vector<Row>& stored) {
    if (live.size() != stored.size()) { refuse(); }
    for (std::size_t row = 0; row < live.size(); ++row) {
        if (live[row].size() != stored[row].size()) { refuse(); }
        for (std::size_t column = 0; column < live[row].size(); ++column) {
            if (live[row][column] != stored[row][column]) { refuse(); }
        }
    }
}
} // namespace

std::uint64_t insert_rows(Connection& connection, const std::vector<std::vector<Row>>& stored,
    std::uint32_t archive_version) {
    std::uint64_t inserted = 0;
    for (std::size_t index = 0; index < std::size(tables); ++index) {
        const auto& table = tables[index];
        if (!table.application) {
            const auto live = read_rows(connection, table, count_rows(connection, table));
            if (archive_version == 9 && index == 0) {
                if (live.size() != stored[index].size() + 1 || stored[index].size() != 9) { refuse(); }
                same_rows(std::vector<Row>(live.begin(),live.begin()+9),stored[index]);
            } else { same_rows(live,stored[index]); }
            continue;
        }
        if (count_rows(connection, table) != 0) { refuse(); }
    }
    for (std::size_t index = 0; index < std::size(tables); ++index) {
        const auto& table = tables[index];
        if (!table.application) { continue; }
        const auto sql = insert_sql(table);
        for (const auto& row : stored[index]) {
            Parameters parameters;
            parameters.reserve(table.count);
            for (std::size_t column = 0; column < table.count; ++column) {
                const auto& cell = row[column];
                if (!cell) { parameters.emplace_back(nullptr); }
                else if (table.columns[column].binary) { parameters.emplace_back(Bytes(cell->begin(), cell->end())); }
                else { parameters.emplace_back(*cell); }
            }
            if (connection.execute_prepared(sql, parameters).affected_rows != 1) { throw Error(ErrorKind::statement, Operation::execute); }
            ++inserted;
        }
    }
    return inserted;
}

} // namespace dc24h::database::backup_detail
