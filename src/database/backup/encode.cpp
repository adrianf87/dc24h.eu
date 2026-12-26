#include "destination.hpp"

namespace dc24h::database::backup_detail {

std::uint64_t write_tables(Destination& destination, Connection& connection) {
    destination.emit(magic.data(), magic.size());
    destination.emit_u32(backup_schema_version);
    destination.emit_u32(static_cast<std::uint32_t>(std::size(tables)));
    std::uint64_t total = 0;
    for (const auto& table : tables) {
        const auto count = count_rows(connection, table);
        const auto rows = read_rows(connection, table, count);
        destination.emit_text(table.name);
        destination.emit_u16(static_cast<std::uint16_t>(table.count));
        for (std::size_t column = 0; column < table.count; ++column) { destination.emit_text(table.columns[column].name); }
        destination.emit_u32(static_cast<std::uint32_t>(count));
        for (const auto& row : rows) {
            for (const auto& cell : row) {
                if (!cell) { destination.emit_u8(0); continue; }
                if (cell->size() > max_cell_bytes) { throw Error(ErrorKind::limit, Operation::fetch); }
                destination.emit_u8(1);
                destination.emit_u32(static_cast<std::uint32_t>(cell->size()));
                destination.emit(cell->data(), cell->size());
            }
        }
        total += count;
    }
    return total;
}

} // namespace dc24h::database::backup_detail
