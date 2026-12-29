#include "internal.hpp"

namespace dc24h::database::backup_detail {

namespace {
struct Cursor {
    const unsigned char* cursor;
    const unsigned char* end;
    explicit Cursor(std::string_view body)
        : cursor(reinterpret_cast<const unsigned char*>(body.data())), end(cursor + body.size()) {}
    void need(std::size_t size) const { if (static_cast<std::size_t>(end - cursor) < size) { refuse(); } }
    unsigned char u8() { need(1); return *cursor++; }
    std::uint16_t u16() {
        need(2);
        const auto value = static_cast<std::uint16_t>(cursor[0] | (static_cast<unsigned int>(cursor[1]) << 8));
        cursor += 2; return value;
    }
    std::uint32_t u32() {
        need(4);
        const auto value = static_cast<std::uint32_t>(cursor[0] | (static_cast<unsigned int>(cursor[1]) << 8) |
            (static_cast<unsigned int>(cursor[2]) << 16) | (static_cast<unsigned int>(cursor[3]) << 24));
        cursor += 4; return value;
    }
    std::string_view bytes(std::size_t size) {
        need(size);
        const std::string_view value(reinterpret_cast<const char*>(cursor), size);
        cursor += size; return value;
    }
    std::string text() { return std::string(bytes(u16())); }
    [[nodiscard]] bool done() const { return cursor == end; }
};
} // namespace

std::vector<std::vector<Row>> parse_body(std::string_view body) {
    Cursor cursor(body);
    if (cursor.bytes(magic.size()) != magic) { refuse(); }
    const auto version = cursor.u32();
    const auto expected = version == backup_schema_version ? std::size(tables) :
        version == 14 ? pre_moderation_table_count :
        version == 9 || version == 10 ? pre_moderation_table_count - 1 : 0;
    const auto table_count = cursor.u32();
    if (expected == 0 || table_count != expected) { refuse(); }
    std::vector<std::vector<Row>> stored;
    stored.reserve(table_count);
    for (std::size_t index = 0; index < table_count; ++index) {
        const auto& table = tables[index];
        if (cursor.text() != table.name || cursor.u16() != table.count) { refuse(); }
        for (std::size_t column = 0; column < table.count; ++column) {
            if (cursor.text() != table.columns[column].name) { refuse(); }
        }
        const auto count = cursor.u32();
        if (count > max_backup_rows) { refuse(); }
        std::vector<Row> rows;
        rows.reserve(count);
        for (std::uint32_t row_index = 0; row_index < count; ++row_index) {
            Row row;
            row.reserve(table.count);
            for (std::size_t column = 0; column < table.count; ++column) {
                const auto tag = cursor.u8();
                if (tag == 0) { row.emplace_back(std::nullopt); continue; }
                if (tag != 1) { refuse(); }
                const auto size = cursor.u32();
                if (size > max_cell_bytes) { refuse(); }
                row.emplace_back(std::string(cursor.bytes(size)));
            }
            rows.push_back(std::move(row));
        }
        stored.push_back(std::move(rows));
    }
    if (!cursor.done()) { refuse(); }
    const auto history_size = stored.front().size();
    // Schema 11–13 archives shipped with the version 10 header.
    if (history_size < version || history_size > (version == 10 ? 13 : version)) { refuse(); }
    return stored;
}

} // namespace dc24h::database::backup_detail
