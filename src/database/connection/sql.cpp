#include "internal.hpp"

namespace dc24h::database::connection_detail {

void check_parameters(std::string_view sql, const Parameters& parameters) {
    if (sql.empty() || sql.size() > max_sql_bytes || sql.find('\0') != std::string_view::npos || parameters.size() > max_parameters) {
        throw Error(ErrorKind::limit, Operation::prepare);
    }
    std::size_t total = 0;
    for (const auto& parameter : parameters) {
        const auto bytes = std::visit([](const auto& value) -> std::size_t {
            using T = std::decay_t<decltype(value)>;
            if constexpr (std::is_same_v<T, std::string> || std::is_same_v<T, Bytes>) { return value.size(); }
            else if constexpr (std::is_same_v<T, std::nullptr_t>) { return 0; }
            else { return sizeof(value); }
        }, parameter);
        if (bytes > max_parameter_bytes || bytes > max_bound_bytes - total) { throw Error(ErrorKind::limit, Operation::bind); }
        total += bytes;
    }
}
Parameters text_parameters(const std::vector<std::string>& values) {
    if (values.size() > max_parameters) { throw Error(ErrorKind::limit, Operation::bind); }
    std::size_t bytes = 0;
    for (const auto& value : values) {
        if (value.size() > max_parameter_bytes || value.size() > max_bound_bytes - bytes) { throw Error(ErrorKind::limit, Operation::bind); }
        bytes += value.size();
    }
    Parameters result;
    result.reserve(values.size());
    for (const auto& value : values) { result.emplace_back(value); }
    return result;
}
bool transactional_sql(std::string_view sql) noexcept {
    while (!sql.empty() && (sql.front() == ' ' || sql.front() == '\t' || sql.front() == '\r' || sql.front() == '\n')) { sql.remove_prefix(1); }
    const auto upper = [](char c) { return c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c; };
    std::size_t end = 0;
    while (end < sql.size() && upper(sql[end]) >= 'A' && upper(sql[end]) <= 'Z') { ++end; }
    const auto word = sql.substr(0, end);
    for (const auto allowed : {"SELECT", "INSERT", "UPDATE", "DELETE", "REPLACE", "WITH"}) {
        const std::string_view name(allowed);
        if (word.size() == name.size() && std::equal(word.begin(), word.end(), name.begin(), [&](char a, char b) { return upper(a) == b; })) { return true; }
    }
    return false;
}

DeferredShape deferred_shape(std::string_view sql, bool backslash_escapes) noexcept {
    // Some MariaDB versions send column metadata for DML RETURNING only on
    // execution. Recognize the clause in already server-prepared SQL.
    const auto identifier_byte = [](unsigned char ch) {
        return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
            (ch >= '0' && ch <= '9') || ch >= 128 || ch == '_' || ch == '$';
    };
    const auto keyword = [](std::string_view word, std::string_view upper) {
        return word.size() == upper.size() && std::equal(word.begin(), word.end(), upper.begin(), [](char a, char b) {
            return (a >= 'a' && a <= 'z' ? a - 'a' + 'A' : a) == b;
        });
    };
    bool first = true, can_return = false, in_cte = false;
    unsigned int depth = 0;
    while (!sql.empty()) {
        const char ch = sql.front();
        if (sql.starts_with("/*!") || sql.starts_with("/*M!")) { return DeferredShape::unknown; }
        if (sql.starts_with("/*")) {
            const auto end = sql.find("*/", 2);
            if (end == sql.npos) { break; }
            sql.remove_prefix(end + 2);
        } else if (ch == '#' || (sql.starts_with("--") && sql.size() > 2 && sql[2] <= ' ')) {
            const auto end = sql.find_first_of("\r\n");
            if (end == sql.npos) { break; }
            sql.remove_prefix(end + 1);
        } else if (ch == '\'' || ch == '"' || ch == '`') {
            sql.remove_prefix(1);
            while (!sql.empty()) {
                const char next = sql.front();
                sql.remove_prefix(1);
                if (sql.empty()) { break; }
                if ((backslash_escapes && ch != '`' && next == '\\') || (next == ch && sql.front() == ch)) {
                    sql.remove_prefix(1);
                } else if (next == ch) { break; }
            }
        } else if (identifier_byte(static_cast<unsigned char>(ch))) {
            std::size_t length = 1;
            while (length < sql.size() && identifier_byte(static_cast<unsigned char>(sql[length]))) { ++length; }
            const auto word = sql.substr(0, length);
            sql.remove_prefix(length);
            if (first) {
                if (keyword(word, "CALL") || keyword(word, "EXECUTE") ||
                    (keyword(word, "BEGIN") && sql.find_first_not_of(" \t\r\n;") != sql.npos)) {
                    return DeferredShape::unknown;
                }
                in_cte = keyword(word, "WITH");
            }
            if (depth == 0 && (first || in_cte)) {
                can_return = keyword(word, "INSERT") || keyword(word, "REPLACE") ||
                    keyword(word, "UPDATE") || keyword(word, "DELETE");
                if (can_return) { in_cte = false; }
            }
            if (depth == 0 && can_return && keyword(word, "RETURNING")) { return DeferredShape::rows; }
            if (first && !can_return && !in_cte) { return DeferredShape::none; }
            first = false;
        } else {
            if (ch == '(') { ++depth; }
            if (ch == ')' && depth > 0) { --depth; }
            sql.remove_prefix(1);
        }
    }
    return DeferredShape::none;
}

} // namespace dc24h::database::connection_detail
