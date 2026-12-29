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

bool host_setting(std::string_view key) {
    return key == certificate_settings[0] || key == certificate_settings[1] || key == tls_renewal_setting ||
        key == session_idle_setting;
}

// The internal response contains a bounded JSON array of ASCII key=value strings.
std::string host_values(std::string_view reply) {
    constexpr std::string_view prefix = "{\"settings\":[";
    if (!reply.starts_with(prefix) || !reply.ends_with("]}")) { return {}; }
    reply.remove_prefix(prefix.size());
    reply.remove_suffix(2);
    std::string result;
    while (!reply.empty()) {
        if (!reply.starts_with('"')) { return {}; }
        const auto end = reply.find('"', 1);
        if (end == std::string_view::npos) { return {}; }
        const auto line = reply.substr(1, end - 1);
        const auto equal = line.find('=');
        if (equal == std::string_view::npos || !host_setting(line.substr(0, equal)) ||
            line.find_first_of("\\\r\n") != std::string_view::npos) { return {}; }
        append_line(result, line);
        reply.remove_prefix(end + 1);
        if (reply.empty()) { break; }
        if (!reply.starts_with(',') || reply.size() == 1) { return {}; }
        reply.remove_prefix(1);
    }
    return result;
}

} // namespace dc24h::api::webadmin_detail

namespace dc24h::api {
using namespace webadmin_detail;

std::string webadmin_reply(const admin::HubCommandJob& job, database::Connection& connection,
    configuration::HubProfile& profile, configuration::Hublist& hublist, const HostSettingsClient& request_host) {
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
        const auto reply = request_host ? request_host(job.actor.account_id, key,
            writing ? std::optional<std::string_view>{input} : std::nullopt) : std::string{};
        const auto delimiter = reply.find("\r\n\r\n");
        const auto body = delimiter == std::string::npos ? std::string_view{} : std::string_view(reply).substr(delimiter + 4);
        if (writing) {
            if (reply.starts_with("HTTP/1.1 200 ") && body == "{\"saved\":true}") {
                return std::string(profile.get()->message("Saved")).append(" ").append(key);
            }
            if (reply.starts_with("HTTP/1.1 400 ")) { return "Invalid WebAdmin value"; }
            if (body == "{\"error\":\"renewal_refused\"}") { return "TLS renewal change refused"; }
            if (body == "{\"error\":\"certificate_refused\"}") { return "Certificate change refused"; }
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
