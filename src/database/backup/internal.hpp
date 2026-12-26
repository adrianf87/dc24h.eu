#pragma once

#include "../migrations_internal.hpp"
#include "../connection_internal.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <charconv>
#include <cerrno>
#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dc24h::database::backup_detail {

inline constexpr std::uint64_t max_backup_bytes = 32u * 1024u * 1024u;
inline constexpr std::uint64_t max_backup_rows = 4096;
inline constexpr std::size_t max_cell_bytes = 65536;
inline constexpr std::string_view magic = "DC24HBK1";
inline constexpr unsigned int backup_schema_version = 14;

struct Column { std::string_view name; bool binary; };
struct Table {
    std::string_view name;
    std::string_view order_by;
    const Column* columns;
    std::size_t count;
    bool application;
};
inline constexpr Column schema_columns[] = {
    {"version", false}, {"name", false}, {"checksum", false}, {"applied_at", false}, {"state", false},
};
inline constexpr Column account_columns[] = {
    {"id", false}, {"name", true}, {"role", true}, {"status", true},
    {"created_at", false}, {"updated_at", false}, {"last_login_at", false}, {"revision", false},
};
inline constexpr Column credential_columns[] = {{"account_id", false}, {"verifier", true}, {"created_at", false}};
inline constexpr Column identity_columns[] = {
    {"account_id", false}, {"nickname", true}, {"cid", true}, {"created_at", false},
};
inline constexpr Column adc_columns[] = {{"account_id", false}, {"secret", true}, {"created_at", false}};
inline constexpr Column ban_columns[] = {
    {"id", false}, {"kind", true}, {"subject", true}, {"reason", true}, {"created_at", false},
    {"expires_at", false}, {"created_by", false}, {"revoked_at", false}, {"revoked_by", false}, {"revision", false},
};
inline constexpr Column audit_columns[] = {
    {"id", false}, {"occurred_at", false}, {"action", true}, {"actor_id", false},
    {"target_kind", true}, {"target_id", false}, {"outcome", true},
};
inline constexpr Column kick_columns[] = {
    {"id", false}, {"occurred_at", false}, {"actor_id", false}, {"target_id", false}, {"outcome", true},
};
inline constexpr Table kick_table{"dc24h_live_kick_audit", "id", kick_columns, std::size(kick_columns), true};
inline constexpr Table tables[] = {
    {"dc24h_schema_migrations", "version", schema_columns, 5, false},
    {"dc24h_accounts", "id", account_columns, 8, true},
    {"dc24h_account_credentials", "account_id", credential_columns, 3, true},
    {"dc24h_account_identities", "account_id", identity_columns, 4, true},
    {"dc24h_account_adc_credentials", "account_id", adc_columns, 3, true},
    {"dc24h_bans", "id", ban_columns, 10, true},
    {"dc24h_audit_events", "id", audit_columns, 7, true},
    kick_table,
};

[[noreturn]] void refuse();
void require_current(Connection& connection);
std::uint64_t count_rows(Connection& connection, const Table& table);
std::vector<Row> read_rows(Connection& connection, const Table& table, std::uint64_t expected);
struct Destination;
std::uint64_t write_tables(Destination& destination, Connection& connection);
std::vector<std::vector<Row>> parse_body(std::string_view body);
std::string read_private_backup(const std::string& path);
std::uint64_t insert_rows(Connection& connection, const std::vector<std::vector<Row>>& stored);

} // namespace dc24h::database::backup_detail
