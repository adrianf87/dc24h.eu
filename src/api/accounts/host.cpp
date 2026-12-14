#include "internal.hpp"

namespace dc24h::api::accounts_detail {
using namespace accounts;

namespace {
std::string_view host_string(std::string_view json, std::string_view prefix) {
    const auto start = json.find(prefix);
    if (start == std::string_view::npos) { return {}; }
    json.remove_prefix(start + prefix.size());
    const auto end = json.find('"');
    return end == std::string_view::npos ? std::string_view{} : json.substr(0, end);
}

std::string webadmin_host_settings(database::Connection& connection, std::uint64_t actor, std::string_view key) {
    std::string result = "{\"settings\":[";
    const auto append = [&](std::string_view name, std::string_view value) {
        if (!result.ends_with('[')) { result += ','; }
        result += json_string(std::string(name) + '=' + std::string(value));
    };
    if (key.empty() || key == session_idle_setting) {
        try { append(session_idle_setting, session_idle_seconds(connection)); }
        catch (...) { if (!key.empty()) { throw; } }
    }
    if (key.empty() || key == certificate_settings[0] || key == certificate_settings[1]) {
        try {
            const auto certificates = certificate_control("status\n", false);
            for (const auto name : certificate_settings) {
                if (!key.empty() && key != name) { continue; }
                const auto target = name.substr(std::string_view("certificates.").size());
                const auto prefix = '"' + std::string(target) + "\":{";
                const auto start = certificates.find(prefix);
                if (start == std::string::npos) { continue; }
                auto selection = std::string_view(certificates).substr(start + prefix.size());
                selection = selection.substr(0, selection.find('}'));
                const auto mode = host_string(selection, "\"mode\":\"");
                const auto directory = host_string(selection, "\"directory\":\"");
                if (mode == "custom") { append(name, mode); }
                else if (mode == "letsencrypt" && valid_lineage(directory)) {
                    append(name, std::string(mode) + ' ' + std::string(directory));
                }
            }
        } catch (const HttpError&) {
            if (!key.empty()) { throw; }
        }
    }
    if (key.empty() || key == tls_renewal_setting) {
        try {
            const auto renewal = tls_controller("status", actor);
            if (renewal.starts_with("{\"schema\":1,\"configured\":true,")) {
                const auto schedule = host_string(renewal, "\"schedule\":\"");
                if (schedule == "active" || schedule == "disabled" || schedule == "inconsistent") {
                    append(tls_renewal_setting, schedule == "active" ? "on" : "off");
                }
            }
        } catch (const HttpError&) {
            if (!key.empty()) { throw; }
        }
    }
    return result + "]}";
}
} // namespace

std::string webadmin_host(const Request& request, const database::Options& options) {
    if (request.method != "POST") { throw HttpError{405,"method_not_allowed"}; }
    Fields fields;
    form(request.body, fields);
    const auto operation = fields.get("operation");
    const auto key = fields.get("key");
    const bool writing = operation == "set";
    if (writing) { fields.exact({"operation", "actor_id", "key", "value"}); }
    else {
        fields.exact({"operation", "actor_id", "key"});
        if (operation != "get") { bad(); }
    }
    const bool certificate = key == certificate_settings[0] || key == certificate_settings[1];
    if (!certificate && key != tls_renewal_setting && key != session_idle_setting && (writing || !key.empty())) { bad(); }
    const auto actor = number(fields.get("actor_id"));
    database::Connection connection(options);
    if (!active_hub_owner(connection, *AccountId::from_value(actor))) { throw HttpError{403,"forbidden"}; }
    if (!writing) { return response(200, webadmin_host_settings(connection, actor, key)); }

    const auto value = fields.get("value");
    if (key == session_idle_setting) {
        set_session_idle_seconds(connection, actor, value);
    } else if (certificate) {
        const auto target = key.substr(std::string_view("certificates.").size());
        const auto separator = value.find(' ');
        const auto mode = value.substr(0, separator);
        const auto directory = separator == std::string_view::npos ? std::string_view{} : value.substr(separator + 1);
        validate_certificate_selection(target, mode, directory);
        (void)select_certificate(connection, actor, stage4_now(), target, mode, directory);
    } else {
        if (value != "on" && value != "off") { bad(); }
        const auto renewal = tls_controller(value == "on" ? "enable" : "disable", actor);
        if (!renewal.ends_with(",\"request_error\":null}\n")) { throw HttpError{409,"renewal_refused"}; }
        if (host_string(renewal, "\"schedule\":\"") != (value == "on" ? "active" : "disabled")) {
            throw HttpError{503,"outcome_unknown"};
        }
    }
    return response(200, "{\"saved\":true}");
}

} // namespace dc24h::api::accounts_detail
