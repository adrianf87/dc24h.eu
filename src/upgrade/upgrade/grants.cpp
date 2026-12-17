#include "internal.hpp"

namespace dc24h::upgrade {
namespace {
const std::regex user_syntax("[a-z][a-z0-9_]{0,63}");

bool allowed_grant(const std::string& line, const std::string& database) {
    auto upper = line;
    std::ranges::transform(upper, upper.begin(), [](unsigned char ch) {
        return static_cast<char>(std::toupper(ch));
    });
    return line.starts_with("GRANT ") && upper.find("WITH GRANT OPTION") == upper.npos &&
        ((line.starts_with("GRANT USAGE ") && line.find(" ON *.* TO ") != line.npos) ||
         line.find(" ON " + database + '.') != line.npos ||
         line.find(" ON PROCEDURE " + database + '.') != line.npos);
}
} // namespace

Json capture_grants(Database& database, const std::string& name, const std::string& id, const std::string& hub_user) {
    static const std::regex installation("[0-9a-f]{64}");
    require(std::regex_match(id, installation), "Invalid installation ID");
    const auto schema = identifier(name);
    const auto web_user = "dc24h_" + id.substr(0, 8) + "_production";
    Json accounts = Json::object();
    for (const auto& user : {web_user, web_user + "_auth", hub_user}) {
        require(std::regex_match(user, user_syntax), "Unsafe service SQL account");
        require(database.sql("SELECT Host FROM mysql.user WHERE User='" + user + "';", "") == Strings{"localhost"},
                "Upgrade requires existing local-only service SQL accounts");
        const auto account = "'" + user + "'@'localhost'";
        const auto grants = database.sql("SHOW GRANTS FOR " + account + ';', "");
        require(!grants.empty() && std::ranges::all_of(grants, [&](const auto& line) { return allowed_grant(line, schema); }),
                "Unexpected external SQL grant; audited migration required");
        accounts[account] = grants;
    }
    return accounts;
}

void restore_grants(Database& database, const Json& saved) {
    static const std::regex account_syntax("'[a-z][a-z0-9_]{0,63}'@'localhost'");
    require(saved.is_object() && !saved.empty() && saved.size() <= 3, "Invalid recovery grant inventory");
    for (const auto& [account, grants] : saved.items()) {
        require(std::regex_match(account, account_syntax) && grants.is_array() && !grants.empty(),
                "Invalid recovery grant inventory");
        const auto statements = grants.get<Strings>();
        auto expected = statements;
        std::ranges::sort(expected);
        const auto observed = [&] {
            auto result = database.sql("SHOW GRANTS FOR " + account + ';', "");
            std::ranges::sort(result);
            return result;
        };
        if (observed() != expected) {
            database.sql("REVOKE ALL PRIVILEGES, GRANT OPTION FROM " + account + ';', "");
            std::string commands;
            for (const auto& line : statements) {
                commands += line.substr(0, line.find_last_not_of(';') + 1) + ";\n";
            }
            database.sql(commands, "");
        }
        require(observed() == expected, "SQL grant rollback verification failed");
    }
}
} // namespace dc24h::upgrade
