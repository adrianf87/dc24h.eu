#pragma once

#include "../migrations_internal.hpp"
#include "../connection_internal.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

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
inline constexpr unsigned int backup_schema_version = 15;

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
inline constexpr Column kick_details_columns[] = {
    {"kick_id", false}, {"actor_id", false}, {"operation_id", true}, {"instance", true},
    {"source", true}, {"category", true}, {"public_reason", true}, {"staff_note", true},
    {"target_kind",true},{"target_subject",true},{"rule_version",true},{"rule_reference",true},
    {"operation_kind",true},{"operation_reference",true},
    {"result", true}, {"resolved_at", false},
};
inline constexpr Column ban_request_columns[] = {
    {"actor_id", false}, {"operation_id", true}, {"position", false}, {"intent", true}, {"ban_id", false},
};
inline constexpr Column ban_replacement_columns[] = {{"old_id",false},{"new_id",false}};
inline constexpr Column ban_plan_columns[] = {
    {"id",false},{"actor_id",false},{"operation_id",true},{"kind",true},{"subject",true},{"reason",true},
    {"issued_at",false},{"starts_at",false},{"ends_at",false},{"duration_seconds",false},{"reviewer_id",false},
    {"requires_approval",false},{"proposal_until",false},{"state",true},{"revision",false},{"ban_id",false},
};
inline constexpr Column ban_review_columns[] = {
    {"ban_id",false},{"assignee_id",false},{"written_by",false},{"due_at",false},{"note",true},{"reviewed_at",false},
};
inline constexpr Column account_restriction_columns[] = {
    {"id",false},{"account_id",false},{"actor_id",false},{"ban_id",false},{"scope",true},{"reason",true},
    {"starts_at",false},{"ends_at",false},{"shortened_until",false},{"revoked_at",false},{"revision",false},
};
inline constexpr Column moderation_case_columns[] = {
    {"id",false},{"reference",true},{"subject_kind",true},{"subject",true},{"title",true},
    {"assigned_to",false},{"created_by",false},{"created_at",false},{"state",true},{"revision",false},
};
inline constexpr Column moderation_event_columns[] = {
    {"id",false},{"case_id",false},{"actor_id",false},{"event_type",true},{"record_id",false},{"message",true},{"occurred_at",false},
};
inline constexpr Column moderation_setting_columns[] = {{"id",false},{"require_approval",false}};
inline constexpr Column moderation_redirect_columns[] = {
    {"id",false},{"label",true},{"address",true},{"enabled",false},{"revision",false},
};
inline constexpr Column moderation_duty_columns[] = {
    {"account_id",false},{"starts_at",false},{"ends_at",false},{"max_seconds",false},{"channels",true},{"scope",true},
    {"revoked_at",false},{"revision",false},
};
inline constexpr Column ban_exception_columns[] = {
    {"id",false},{"ban_id",false},{"account_id",false},{"created_by",false},{"reason",true},
    {"ends_at",false},{"revoked_at",false},{"revision",false},
};
inline constexpr Column mail_preference_columns[] = {{"account_id",false},{"enabled",false}};
inline constexpr Column moderation_mail_columns[] = {
    {"id",false},{"account_id",false},{"ban_id",false},{"ban_revision",false},{"created_at",false},
    {"state",true},{"attempted_at",false},
};
inline constexpr std::size_t pre_moderation_table_count = 8;
inline constexpr Table tables[] = {
    {"dc24h_schema_migrations", "version", schema_columns, 5, false},
    {"dc24h_accounts", "id", account_columns, 8, true},
    {"dc24h_account_credentials", "account_id", credential_columns, 3, true},
    {"dc24h_account_identities", "account_id", identity_columns, 4, true},
    {"dc24h_account_adc_credentials", "account_id", adc_columns, 3, true},
    {"dc24h_bans", "id", ban_columns, 10, true},
    {"dc24h_audit_events", "id", audit_columns, 7, true},
    kick_table,
    {"dc24h_live_kick_details", "kick_id", kick_details_columns, std::size(kick_details_columns), true},
    {"dc24h_ban_requests", "actor_id,operation_id,position", ban_request_columns, std::size(ban_request_columns), true},
    {"dc24h_ban_replacements", "old_id", ban_replacement_columns, std::size(ban_replacement_columns), true},
    {"dc24h_ban_plans", "id", ban_plan_columns, std::size(ban_plan_columns), true},
    {"dc24h_ban_reviews", "ban_id", ban_review_columns, std::size(ban_review_columns), true},
    {"dc24h_account_restrictions", "id", account_restriction_columns, std::size(account_restriction_columns), true},
    {"dc24h_moderation_cases", "id", moderation_case_columns, std::size(moderation_case_columns), true},
    {"dc24h_moderation_case_events", "id", moderation_event_columns, std::size(moderation_event_columns), true},
    {"dc24h_moderation_settings", "id", moderation_setting_columns, std::size(moderation_setting_columns), true},
    {"dc24h_moderation_redirects", "id", moderation_redirect_columns, std::size(moderation_redirect_columns), true},
    {"dc24h_moderation_duties", "account_id", moderation_duty_columns, std::size(moderation_duty_columns), true},
    {"dc24h_ban_ip_exceptions", "id", ban_exception_columns, std::size(ban_exception_columns), true},
    {"dc24h_moderation_mail_preferences", "account_id", mail_preference_columns, std::size(mail_preference_columns), true},
    {"dc24h_moderation_mail", "id", moderation_mail_columns, std::size(moderation_mail_columns), true},
};

[[noreturn]] void refuse();
void require_current(Connection& connection);
std::uint64_t count_rows(Connection& connection, const Table& table);
std::vector<Row> read_rows(Connection& connection, const Table& table, std::uint64_t expected);
void lock_empty_table(Connection& connection, const Table& table);
struct Destination;
std::uint64_t write_tables(Destination& destination, Connection& connection);
std::vector<std::vector<Row>> parse_body(std::string_view body);
std::string read_backup_bytes(const std::string& path);
std::string read_private_backup(const std::string& path);
std::uint64_t insert_rows(Connection& connection, const std::vector<std::vector<Row>>& stored);

} // namespace dc24h::database::backup_detail
