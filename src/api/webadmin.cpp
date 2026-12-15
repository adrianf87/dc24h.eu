#include "webadmin/internal.hpp"

namespace dc24h::api::webadmin_detail {

std::string_view word(std::string_view& input) {
    const auto first = input.find_first_not_of(' ');
    if (first == std::string_view::npos) { input = {}; return {}; }
    input.remove_prefix(first);
    const auto end = input.find(' ');
    const auto result = input.substr(0, end);
    input.remove_prefix(end == std::string_view::npos ? input.size() : end + 1);
    return result;
}

void append_line(std::string& output, std::string_view line) {
    if (!output.empty()) { output += '\n'; }
    output += line;
}

} // namespace dc24h::api::webadmin_detail

namespace dc24h::api {
using namespace webadmin_detail;

bool active_hub_owner(database::Connection& connection, accounts::AccountId account) {
    return connection.scalar(
        "SELECT COUNT(*) FROM dc24h_accounts a JOIN dc24h_account_adc_credentials c ON c.account_id=a.id "
        "WHERE a.id=? AND a.role='owner' AND a.status='active'", {std::to_string(account.value())}) == "1";
}

void set_hub_language(database::Connection& connection, std::uint64_t actor, configuration::HubProfile& profile,
    std::string_view code, std::string_view expected) {
    write_hub_setting(connection, actor, [&] { profile.set_language(code, expected); });
}

std::string webadmin_reply(const admin::HubCommandJob& job, database::Connection& connection,
    configuration::HubProfile& profile, configuration::Hublist& hublist, const Options& account_api, std::stop_token stop) {
    auto input = std::string_view(job.input);
    const auto operation = word(input);
    auto key = word(input);
    const bool reading = operation == "get" && input.find_first_not_of(' ') == std::string_view::npos;
    const bool writing = operation == "set";
    if (!operation.empty() && (key.empty() || (!reading && !writing))) {
        return std::string(admin::webadmin_usage);
    }
    if (reading && key == "config") { key = {}; }
    if (key == "język" || key == "language") { key = hub_language_setting; }
    if (writing && key == hub_language_setting) {
        if (!profile.profile_editable()) { return "Hub language is read-only"; }
        const auto first = word(input);
        const auto second = word(input);
        if (!hub::valid_language_code(first) || (!second.empty() && !hub::valid_language_code(second)) ||
            !word(input).empty()) { return "Use !webadmin set język [current-code] <code>"; }
        const auto code = second.empty() ? first : second;
        set_hub_language(connection, job.actor.account_id.value(), profile, code,
            second.empty() ? std::string_view{} : first);
        const auto current = profile.get();
        return std::string(current->message("Saved")) + " " + std::string(hub_language_setting) + '=' + std::string(code);
    }
    const bool listing = key.empty();
    const bool host = host_setting(key);
    std::string local = host ? std::string{} : webadmin_values(profile, hublist, key);
    if (host || listing) {
        const auto reply = request_host_settings(account_api, job.actor.account_id, key,
            writing ? std::optional<std::string_view>{input} : std::nullopt, stop);
        const auto delimiter = reply.find("\r\n\r\n");
        const auto body = delimiter == std::string::npos ? std::string_view{} : std::string_view(reply).substr(delimiter + 4);
        if (writing) {
            if (reply.starts_with("HTTP/1.1 200 ") && body == "{\"saved\":true}") {
                return std::string(profile.get()->message("Saved")).append(" ").append(key);
            }
            if (reply.starts_with("HTTP/1.1 400 ")) { return "Invalid WebAdmin value"; }
            if (body == "{\"error\":\"renewal_refused\"}") { return "TLS renewal change refused"; }
            if (reply.starts_with("HTTP/1.1 200 ") || body == "{\"error\":\"outcome_unknown\"}") {
                throw configuration::WriteOutcomeUnknown();
            }
            return "WebAdmin setting unavailable";
        }
        if (reply.starts_with("HTTP/1.1 200 ")) {
            const auto values = host_values(body);
            if (!values.empty()) { append_line(local, values); }
        }
    }
    if (local.empty()) { return listing ? "No editable WebAdmin settings" : "WebAdmin setting unavailable"; }
    if (listing) {
        return ("\n" + local + "\n\n").append(profile.get()->message("Use !webadmin set <key> <value> to save a setting."));
    }
    if (!writing) { return local; }
    if (key.starts_with("bot.") && !profile.profile_editable()) { return "Bot settings are read-only"; }
    if (key.starts_with(users_prefix) && !profile.profile_editable()) { return "User settings are read-only"; }
    if (key == send_user_info && !profile.profile_editable()) { return "Hub profile is read-only"; }

    write_hub_setting(connection, job.actor.account_id.value(), [&] {
        edit_hub_settings(profile, hublist, key, input);
    });
    return std::string(profile.get()->message("Saved")).append(" ").append(key);
}

} // namespace dc24h::api
