#include "internal.hpp"

namespace dc24h::upgrade {
using namespace upgrade_detail;

namespace {
std::uint64_t row_count(Database& db, const std::string& name, const std::string& table) {
    const auto result = db.sql("SELECT COUNT(*) FROM " + identifier(table) + ";", name);
    require(result.size() == 1 && !result[0].empty() &&
            result[0].find_first_not_of("0123456789") == std::string::npos, "Malformed row count");
    return std::stoull(result[0]);
}

Strings table_names(const Json& tables) {
    Strings output;
    for (const auto& table : tables) {
        output.push_back(table.at("name").get<std::string>());
    }
    return output;
}

void verify_foreign_keys(Database& scratch, const std::string& name) {
    const auto keys = scratch.rows(
        "SELECT JSON_OBJECT('table',TABLE_NAME,'constraint',CONSTRAINT_NAME,'column',COLUMN_NAME,"
        "'ref_table',REFERENCED_TABLE_NAME,'ref_column',REFERENCED_COLUMN_NAME,"
        "'ref_schema',REFERENCED_TABLE_SCHEMA) FROM information_schema.KEY_COLUMN_USAGE "
        "WHERE TABLE_SCHEMA=DATABASE() AND REFERENCED_TABLE_NAME IS NOT NULL "
        "ORDER BY TABLE_NAME,CONSTRAINT_NAME,ORDINAL_POSITION;", name);
    std::map<std::tuple<std::string, std::string, std::string>, std::vector<Json>> groups;
    for (const auto& key : keys) {
        require(key.at("ref_schema") == name, "Cross-schema foreign key is not supported");
        groups[{key.at("table").get<std::string>(), key.at("constraint").get<std::string>(),
                key.at("ref_table").get<std::string>()}].push_back(key);
    }
    for (const auto& [key, columns] : groups) {
        std::string match, non_null;
        for (const auto& column : columns) {
            const auto delim = match.empty() ? "" : " AND ";
            const auto child = identifier(column.at("column").get<std::string>());
            const auto parent = identifier(column.at("ref_column").get<std::string>());
            match += delim + ("p." + parent + "=c." + child);
            non_null += delim + ("c." + child + " IS NOT NULL");
        }
        require(scratch.sql("SELECT COUNT(*) FROM " + identifier(std::get<0>(key)) + " c WHERE " +
                            non_null + " AND NOT EXISTS (SELECT 1 FROM " + identifier(std::get<2>(key)) +
                            " p WHERE " + match + ");", name) == Strings{"0"}, "Foreign-key integrity check failed");
    }
}
} // namespace

RebuiltDatabase rebuild_database(Database& source, Database& scratch, const std::string& name,
                                 const fs::path& folder, const std::function<void()>& migrate,
                                 const fs::path& original, const std::string& original_hash) {
    assert_scratch(source, scratch, name, true);
    scratch.restore(original, original_hash);
    const auto source_hash = source.dump(name, folder / "original-data.sql", "data");
    require(scratch.dump(name, folder / "restored-data.sql", "data") == source_hash,
            "Restored backup differs from the source database");
    const auto original_tables = scratch.tables(name);
    check_tables(original_tables);
    std::map<std::string, std::uint64_t> rows;
    for (const auto& table : table_names(original_tables)) {
        rows.emplace(table, row_count(scratch, name, table));
    }
    migrate();
    const auto tables = scratch.tables(name);
    check_tables(tables);
    const auto target_names = table_names(tables);
    for (const auto& [table, count] : rows) {
        require(std::ranges::find(target_names, table) != target_names.end(), "Migration removed an existing table");
        require(row_count(scratch, name, table) >= count, "Migration removed existing rows: " + table);
    }
    const auto migrated_data = folder / "migrated-data.sql";
    const auto migrated_schema = folder / "migrated-schema.sql";
    const auto data_hash = scratch.dump(name, migrated_data, "data");
    scratch.dump(name, migrated_schema, "schema");

    assert_scratch(source, scratch, name, false);
    scratch.drop(name);
    scratch.create(name);
    migrate();
    const auto clean = scratch.tables(name);
    check_tables(clean);
    const auto clean_names = table_names(clean);
    require(target_names == clean_names, "Clean catalog and migrated backup have different tables");
    const auto clean_schema = folder / "clean-schema.sql";
    scratch.dump(name, clean_schema, "schema");
    require(normalized_schema(clean_schema) == normalized_schema(migrated_schema),
            "Clean catalog and migrated backup have different DDL; explicit transform required");
    std::string clear = "SET FOREIGN_KEY_CHECKS=0;\n";
    for (auto table = clean_names.rbegin(); table != clean_names.rend(); ++table) {
        clear += "DELETE FROM " + identifier(*table) + ";\n";
    }
    scratch.sql(clear + "SET FOREIGN_KEY_CHECKS=1;", name);
    scratch.restore(migrated_data, data_hash, name);
    for (const auto& table : tables) {
        if (!table.at("next").is_null()) {
            const auto value = sql_token(table.at("next"));
            require(!value.empty() && value.find_first_not_of("0123456789") == value.npos, "Invalid AUTO_INCREMENT");
            scratch.sql("ALTER TABLE " + identifier(table.at("name").get<std::string>()) +
                        " AUTO_INCREMENT=" + value + ';', name);
        }
    }
    require(scratch.tables(name) == tables, "Table metadata or AUTO_INCREMENT changed");
    require(scratch.dump(name, folder / "clean-data.sql", "data") == data_hash,
            "Clean schema data differs from the migrated backup");
    verify_foreign_keys(scratch, name);
    const auto prepared = folder / "prepared.sql";
    return {prepared, scratch.dump(name, prepared), data_hash};
}

} // namespace dc24h::upgrade
