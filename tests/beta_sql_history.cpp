#include "beta_recovery_support.hpp"

#include <charconv>
#include <fstream>
#include <iomanip>
#include <limits>
#include <regex>
#include <set>
#include <sstream>

namespace beta_test {
MigrationIdentities migration_identities(const fs::path& migrations) {
    const auto doc = Json::parse(read_file(migrations / "manifest.json"));
    const auto& catalog = member(doc, "migrations");
    require(doc.is_object() && doc.size() == 1 && catalog.is_array() &&
            catalog.size() >= min_recovery_migration_version && catalog.size() <= max_recovery_migration_version,
            "Missing trusted migration catalog");
    MigrationIdentities expected;
    static const std::regex safe_name("[a-z][a-z0-9_]{0,127}");
    for (std::size_t i = 0; i < catalog.size(); ++i) {
        const auto version = static_cast<int>(i + 1);
        const auto& row = catalog.at(i);
        const auto& files = member(row, "files");
        const auto& name = member(row, "name");
        require(row.is_object() && row.size() == 3 && member(row, "version").is_number_integer() &&
                row.at("version") == version && name.is_string() && std::regex_match(name.get_ref<const std::string&>(), safe_name) &&
                files.is_array() && !files.empty() && files.size() <= 32, "Invalid trusted migration catalog");
        std::ostringstream prefix;
        prefix << std::setfill('0') << std::setw(4) << version << '_' << name.get_ref<const std::string&>();
        const std::regex filename(prefix.str() + "(_[0-9]{2})?\\.sql");
        std::set<std::string> seen;
        std::string payload;
        for (const auto& file : files) {
            require(file.is_string() && std::regex_match(file.get_ref<const std::string&>(), filename) &&
                    seen.insert(file.get_ref<const std::string&>()).second, "Invalid migration filename");
            const auto sql = read_file(migrations / file.get_ref<const std::string&>());
            require(!sql.empty() && sql.size() <= 65536 && sql.find('\0') == sql.npos && sql.find('\r') == sql.npos,
                    "Invalid migration source");
            if (files.size() > 1) {
                payload += std::to_string(sql.size()) + ':';
            }
            payload += sql;
        }
        expected.emplace(version, std::pair{name.get<std::string>(), sha256(payload)});
    }
    return expected;
}

std::string redacted_row_shape(std::string_view values) {
    const auto sample = trim(values.substr(0, 2048));
    if (!sample.starts_with('(')) {
        return "missing_tuple";
    }
    bool quoted = false, escaped = false;
    std::size_t start = 1;
    std::string kinds;
    static const std::regex integer("[0-9]+");
    static const std::regex hex("0[xX][0-9a-fA-F]+");
    static const std::regex null("NULL", std::regex::icase);
    for (std::size_t i = 1; i < sample.size(); ++i) {
        const char ch = sample[i];
        if (quoted) {
            if (escaped) {
                escaped = false;
            } else if (ch == '\\') {
                escaped = true;
            } else if (ch == '\'') {
                quoted = false;
            }
        } else if (ch == '\'') {
            quoted = true;
        } else if (ch == ',' || ch == ')') {
            const auto field = trim(std::string_view(sample).substr(start, i - start));
            if (std::regex_match(field, integer)) {
                kinds += 'n';
            } else if (field.size() >= 2 && field.front() == '\'' && field.back() == '\'') {
                kinds += 'q';
            } else if (std::regex_match(field, hex)) {
                kinds += 'h';
            } else if (std::regex_match(field, null)) {
                kinds += 'z';
            } else {
                kinds += 'x';
            }
            if (ch == ')') {
                return kinds.size() <= 8 ? "fields" + std::to_string(kinds.size()) + '_' + kinds : "too_many_fields";
            }
            start = i + 1;
        }
    }
    return "incomplete_tuple";
}

namespace {
constexpr std::size_t line_limit = 1024 * 1024;
using ReadLine = std::function<std::optional<std::string_view>()>;

int parse_migration_rows(const ReadLine& next_line, const MigrationIdentities& expected) {
    static const std::regex create(R"(^CREATE TABLE(?: IF NOT EXISTS)?\s+`?dc24h_schema_migrations`?\s*\($)",
                                   std::regex::icase);
    static const std::regex prefix(R"(^INSERT INTO\s+`?dc24h_schema_migrations`?\s+VALUES\b)",
                                   std::regex::icase);
    static const std::regex entry(R"(\(\s*([1-9][0-9]*)\s*,\s*'([a-z0-9_]+)'\s*,\s*'([0-9a-f]{64})'\s*,\s*'[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?'\s*,\s*'applied'\s*\))");
    constexpr std::size_t statement_limit = 64 * 1024;
    int declarations = 0;
    std::set<int> seen;
    while (const auto line = next_line()) {
        const auto first = line->find_first_not_of(" \t\r");
        const auto head = first == line->npos ? std::string_view{} : line->substr(first);
        if (line->size() >= line_limit) {
            require(head.substr(0, 128).find("dc24h_schema_migrations") == head.npos,
                    "Oversized migration export line");
            continue;
        }
        const auto statement_head = trim(head.substr(0, 256));
        if (head.size() <= 256 && std::regex_match(statement_head, create)) {
            ++declarations;
        }
        std::smatch instruction;
        if (!std::regex_search(statement_head, instruction, prefix)) {
            continue;
        }
        auto values = trim(head.substr(static_cast<std::size_t>(instruction.length())));
        while (!values.ends_with(';')) {
            require(values.size() < statement_limit, "Incomplete or oversized migration export");
            const auto continuation = next_line();
            require(continuation && continuation->size() < statement_limit &&
                    values.size() + continuation->size() < statement_limit,
                    "Incomplete or oversized migration export");
            values += ' ' + trim(*continuation);
        }
        require(values.size() <= statement_limit, "Oversized migration export");
        std::string_view remaining(values);
        while (true) {
            const auto first_row = remaining.find_first_not_of(" \t\r\n");
            require(first_row != remaining.npos && remaining[first_row] == '(',
                    "Malformed migration export (row separator)");
            const auto last_row = remaining.find(')', first_row);
            require(last_row != remaining.npos && last_row - first_row < 2048,
                    "Malformed migration export (row length)");
            const auto row = remaining.substr(first_row, last_row - first_row + 1);
            std::match_results<std::string_view::const_iterator> fields;
            require(std::regex_match(row.begin(), row.end(), fields, entry),
                    "Malformed migration export (row shape: " + redacted_row_shape(row) + ')');
            const auto version_text = fields[1].str();
            int version = 0;
            const auto parsed = std::from_chars(version_text.data(), version_text.data() + version_text.size(), version);
            const auto identity = expected.find(version);
            require(parsed.ec == std::errc{} && identity != expected.end() &&
                    identity->second == std::pair{fields[2].str(), fields[3].str()} && seen.insert(version).second,
                    "Unexpected or duplicate migration identity");
            const auto separator = remaining.find_first_not_of(" \t\r\n", last_row + 1);
            require(separator != remaining.npos, "Malformed migration export (row terminator)");
            if (remaining[separator] == ';') {
                require(separator + 1 == remaining.size(), "Malformed migration export (row terminator)");
                break;
            }
            require(remaining[separator] == ',', "Malformed migration export (row separator)");
            remaining.remove_prefix(separator + 1);
        }
    }
    require(declarations == 1 && seen.size() >= min_recovery_migration_version && seen.size() <= expected.size() &&
            *seen.begin() == 1 && *seen.rbegin() == static_cast<int>(seen.size()),
            "Incomplete matched schema migration export");
    return static_cast<int>(seen.size());
}
} // namespace

int sql_migration_rows(std::string_view dump, const MigrationIdentities& expected) {
    return parse_migration_rows([&]() -> std::optional<std::string_view> {
        if (dump.empty()) {
            return std::nullopt;
        }
        const auto end = dump.find('\n');
        const auto line = dump.substr(0, end);
        dump.remove_prefix(end == dump.npos ? dump.size() : end + 1);
        return line;
    }, expected);
}

int sql_migration_rows(int dump_fd, const MigrationIdentities& expected) {
    // Reopen the already pinned inode, independently of the hash reader's offset.
    std::ifstream input("/proc/self/fd/" + std::to_string(dump_fd), std::ios::binary);
    require(input.good(), "Cannot scan SQL migration history");
    std::string buffer(line_limit + 1, '\0');
    return parse_migration_rows([&]() -> std::optional<std::string_view> {
        if (input.eof()) {
            return std::nullopt;
        }
        input.getline(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        require(!input.bad(), "Cannot scan SQL migration history");
        const auto count = static_cast<std::size_t>(input.gcount());
        if (count == 0) {
            require(input.eof(), "Cannot read SQL migration history");
            return std::nullopt;
        }
        if (input.fail() && !input.eof()) {
            // An extended INSERT for another table can span megabytes.
            input.clear();
            input.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            require(!input.bad(), "Cannot skip an oversized SQL export line");
            return std::string_view(buffer.data(), count);
        }
        return std::string_view(buffer.data(), count - (input.eof() ? 0U : 1U));
    }, expected);
}
} // namespace beta_test
