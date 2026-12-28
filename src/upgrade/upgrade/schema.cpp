#include "internal.hpp"

namespace dc24h::upgrade::upgrade_detail {

std::string sql_token(const Json& value) {
    return value.is_string() ? value.get<std::string>() : value.dump();
}

} // namespace dc24h::upgrade::upgrade_detail

namespace dc24h::upgrade {
using namespace upgrade_detail;

void assert_scratch(Database& source, Database& scratch, const std::string& name, bool empty) {
    const auto prod = source.info();
    const auto test = scratch.info();
    const fs::path old = prod.at("datadir").get<std::string>();
    const fs::path target = test.at("datadir").get<std::string>();
    require(!fs::equivalent(old, target) && !inside(fs::canonical(old), fs::canonical(target)) &&
            !inside(fs::canonical(target), fs::canonical(old)) && prod.at("version") == test.at("version"),
            "Scratch must use a distinct datadir and the same MariaDB version");
    // MariaDB records the connection collation of stored procedures in DDL.
    require(prod.at("charset") == test.at("charset") && prod.at("collation") == test.at("collation"),
            "Scratch must match the source MariaDB character_set_server and collation_server");
    auto events = sql_token(test.at("events"));
    std::ranges::transform(events, events.begin(), [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
    require(sql_token(test.at("network")) == "1" && sql_token(test.at("binlog")) == "0" &&
            (events == "OFF" || events == "DISABLED" || events == "0"),
            "Scratch must be socket-only, without binlog or events");
    std::set<std::string> allowed{"mysql", "information_schema", "performance_schema", "sys"};
    if (!empty) {
        allowed.insert(name);
    }
    require(std::ranges::includes(allowed, scratch.schemas()), "Scratch contains unexpected databases");
    scratch.idle();
}

std::string normalized_schema(const fs::path& path) {
    require(fs::file_size(path) <= 16U * 1024U * 1024U, "Schema dump is too large");
    std::ifstream input(path, std::ios::binary);
    require(input.good(), "Cannot read schema dump");
    static const std::regex increments(R"((^|\n)(\) ENGINE=[a-zA-Z0-9_]+) AUTO_INCREMENT=[0-9]+)");
    const std::string original{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    return std::regex_replace(original, increments, "$1$2");
}

void check_tables(const Json& tables) {
    require(tables.is_array() && !tables.empty(), "Migration requires a set of InnoDB tables");
    std::set<std::string> names;
    for (const auto& row : tables) {
        require(row.at("type") == "BASE TABLE" && row.at("engine") == "InnoDB",
                "Unexpected non-InnoDB table or view; explicit migration required");
        const auto name = row.at("name").get<std::string>();
        (void)identifier(name);
        require(names.insert(name).second, "Duplicate table metadata");
    }
}

} // namespace dc24h::upgrade

