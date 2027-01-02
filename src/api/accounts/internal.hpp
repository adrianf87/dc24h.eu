#pragma once

#include "dc24h/api/accounts.hpp"
#include "dc24h/api/http.hpp"
#include "dc24h/api/webadmin.hpp"
#include "dc24h/admin/access.hpp"
#include "dc24h/admin/core.hpp"
#include "dc24h/audit/repository.hpp"
#include "dc24h/accounts/password_security.hpp"
#include "dc24h/accounts/registration.hpp"
#include "../../accounts/registration_internal.hpp"
#include "dc24h/configuration/configuration.hpp"
#include "dc24h/hublist/registration.hpp"
#include "dc24h/security/roles.hpp"
#include <openssl/crypto.h>
#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <limits>
#include <map>
#ifndef _WIN32
#include <pwd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif
#include <stdexcept>
#include <cstring>

namespace dc24h::api::accounts_detail {

struct HttpError { unsigned status; const char* key; };
[[noreturn]] void bad();

struct Fields {
    std::map<std::string,std::string> values;
    ~Fields() { for(auto& [key,value]:values){(void)key;OPENSSL_cleanse(value.data(),value.size());} }
    std::string_view get(const char* name) const { auto it=values.find(name); if(it==values.end()){bad();}return it->second; }
    void exact(std::initializer_list<const char*> keys) const {
        if(values.size()!=keys.size()){bad();}for(auto key:keys){(void)get(key);}
    }
};

struct Stage4Actor {
    admin::AccountRef account;
    accounts::Role role;
};

std::uint64_t number(std::string_view text, bool zero = false);
void require_grant_actor(std::uint64_t actor, std::uint64_t proof_actor);
std::string json_string(std::string_view text);
std::string json(const accounts::StoredAccount& stored);
void form(std::string_view body, Fields& fields, std::size_t maximum_fields = 7,
    std::size_t maximum_bytes = max_form_bytes, std::string_view multiline_field = {});

std::string ban_write_response(const bans::Record& record);
std::string ban_record_json(const bans::Record& record);
std::string serve_bans(const Request& request, admin::Engine& engine, std::uint64_t actor, bool& written);
std::string access_json(const admin::IssuedAccess& issued, accounts::Role role, security::RolePolicy roles);
std::string issue_access(const Request& request, admin::AccessGate& gate, security::RolePolicy roles);
admin::AuthorizedAccess authorize_access(const Request& request, admin::AccessGate& gate);
std::string administration(const admin::Engine& engine);
std::string management_json(accounts::Role role);
void management_contract(accounts::Role role, std::string_view body);
std::string audit_page(const audit::Page& page);
std::string serve(const Request& request, admin::Engine& engine, std::uint64_t actor, bool& written);

std::string configuration_review_request(const Request& request, const configuration::Review& review, accounts::Role role);
std::string configuration_write_request(const Request& request, const configuration::Review& review,
    const database::Options& database_options, std::uint64_t actor, accounts::Role role, bool& written);
std::string hub_status_request(const Request& request);
std::string hub_action_request(const Request& request, const database::Options& options, std::uint64_t actor, bool& written);

std::int64_t stage4_now();
Stage4Actor stage4_actor(database::Connection& connection, std::string_view digest, std::int64_t now, bool staff_only = true);
std::string session_idle_seconds(database::Connection& connection);
void set_session_idle_seconds(database::Connection& connection, std::uint64_t actor, std::string_view value);

std::string tls_controller(std::string_view operation, std::uint64_t actor);
std::string stage4_tls_renewal(const Request& request, const database::Options& options);
std::string certificate_control(std::string_view message, bool mutation);
bool valid_lineage(std::string_view directory);
void validate_certificate_selection(std::string_view target, std::string_view mode, std::string_view directory);
std::string select_certificate(database::Connection& connection, std::uint64_t actor, std::int64_t at,
    std::string_view target, std::string_view mode, std::string_view directory);
std::string stage4_certificate_selection(const Fields& fields, database::Connection& connection, const Stage4Actor& actor);
std::string webadmin_host(const Request& request, const database::Options& options);
std::string stage4_admin(const Request& request, const database::Options& options, admin::Engine& engine, bool& written);
std::string kick_history(const Fields& fields, database::Connection& connection, Stage4Actor actor);
std::string live_bans(const Fields& fields, database::Connection& connection, Stage4Actor actor,
    const LiveModerator& live, std::string_view instance, bool degraded);
std::string ban_decisions(const Fields& fields, database::Connection& connection, Stage4Actor actor, bool& written);
std::string moderation_cases(const Fields& fields, database::Connection& connection, Stage4Actor actor, bool& written);
std::string public_appeal(const Fields& fields, database::Connection& connection, bool& written);
std::string moderation_controls(const Fields& fields, database::Connection& connection, Stage4Actor actor, bool& written);

} // namespace dc24h::api::accounts_detail
