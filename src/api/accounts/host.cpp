#include "internal.hpp"
#ifdef _WIN32
#include "../webadmin/audit.hpp"
#include "../../platform/windows/stage4_pipe.hpp"
#include <nlohmann/json.hpp>
#endif

namespace dc24h::api::accounts_detail {
using namespace accounts;

namespace {
#ifdef _WIN32
using nlohmann::json;

bool windows_lineage(std::string_view directory) {
    constexpr std::string_view prefix = "/windows-acme/";
    if (!directory.starts_with(prefix)) { return false; }
    const auto name = directory.substr(prefix.size());
    constexpr std::string_view alphanumeric = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    return !name.empty() && name.size() <= 128 && !name.ends_with('.') &&
        alphanumeric.find(name.front()) != alphanumeric.npos &&
        name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") == name.npos;
}

json windows_maintenance(database::Connection& connection, std::uint64_t actor, const json& fields, bool writing) {
    if (!active_hub_owner(connection, *AccountId::from_value(actor))) { throw HttpError{403,"forbidden"}; }
    std::string wire;
    try { wire = windows::stage4_adc_maintenance_request(fields.dump()); }
    catch (...) {
        if (writing) { throw configuration::WriteOutcomeUnknown(); }
        throw HttpError{503,"unavailable"};
    }
    if (wire.starts_with("HTTP/1.1 400 ")) { bad(); }
    if (wire.starts_with("HTTP/1.1 403 ")) { throw HttpError{403,"forbidden"}; }
    if (wire.starts_with("HTTP/1.1 409 ")) {
        const auto& operation = fields.at("operation").get_ref<const std::string&>();
        throw HttpError{409, operation.starts_with("renewal.") ? "renewal_refused" : "certificate_refused"};
    }
    const auto boundary = wire.find("\r\n\r\n");
    if (wire.starts_with("HTTP/1.1 200 ") && boundary != wire.npos) {
        auto value = json::parse(std::string_view(wire).substr(boundary + 4), nullptr, false);
        if (value.is_object()) { return value; }
    }
    if (writing) { throw configuration::WriteOutcomeUnknown(); }
    throw HttpError{503,"unavailable"};
}

std::string certificate_target(std::string_view key) {
    return std::string(key.substr(std::string_view("certificates.").size()));
}

std::string certificate_selection(const json& values, std::string_view key) {
    const auto selected = values.find(certificate_target(key));
    if (selected == values.end() || !selected->is_object()) { return {}; }
    const auto mode = selected->find("mode");
    if (mode == selected->end()) { return {}; }
    if (*mode == "custom") { return "custom"; }
    const auto path = selected->find("directory");
    if (*mode == "letsencrypt" && path != selected->end() && path->is_string()) {
        const auto& directory = path->get_ref<const std::string&>();
        if (windows_lineage(directory)) { return "letsencrypt " + directory; }
    }
    return {};
}

void set_windows_host(database::Connection& connection, std::uint64_t actor, std::string_view key, std::string_view value) {
    if (key == tls_renewal_setting) {
        if (value != "on" && value != "off") { bad(); }
        const json fields{{"operation", value == "on" ? "renewal.enable" : "renewal.disable"}};
        webadmin_detail::write_hub_setting(connection, actor, [&] {
            const auto outcome = windows_maintenance(connection, actor, fields, true);
            if (!outcome.contains("request_error") || !outcome["request_error"].is_null() ||
                !outcome.contains("schedule") || outcome["schedule"] != (value == "on" ? "active" : "disabled")) {
                throw configuration::WriteOutcomeUnknown();
            }
        });
        return;
    }
    const auto separator = value.find(' ');
    const auto mode = value.substr(0, separator);
    const auto directory = separator == value.npos ? std::string_view{} : value.substr(separator + 1);
    if ((mode != "custom" || !directory.empty()) && (mode != "letsencrypt" || !windows_lineage(directory))) { bad(); }
    const auto expected = mode == "custom" ? std::string(mode) : std::string(mode) + ' ' + std::string(directory);
    const json fields{{"operation", "certificates.set"}, {"target", certificate_target(key)}, {"mode", mode}, {"directory", directory}};
    webadmin_detail::write_hub_setting(connection, actor, [&] {
        const auto outcome = windows_maintenance(connection, actor, fields, true);
        if (certificate_selection(outcome, key) != expected) { throw configuration::WriteOutcomeUnknown(); }
    });
}
#else
std::string_view host_string(std::string_view json, std::string_view prefix) {
    const auto start = json.find(prefix);
    if (start == std::string_view::npos) { return {}; }
    json.remove_prefix(start + prefix.size());
    const auto end = json.find('"');
    return end == std::string_view::npos ? std::string_view{} : json.substr(0, end);
}
#endif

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
#ifndef _WIN32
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
#else
    if (key.empty() || key == certificate_settings[0] || key == certificate_settings[1]) {
        try {
            const auto certificates = windows_maintenance(connection, actor, {{"operation", "certificates.status"}}, false);
            for (const auto name : certificate_settings) {
                if (!key.empty() && key != name) { continue; }
                const auto selection = certificate_selection(certificates, name);
                if (!selection.empty()) { append(name, selection); }
            }
        } catch (const HttpError&) {
            if (!key.empty()) { throw; }
        }
    }
    if (key.empty() || key == tls_renewal_setting) {
        try {
            const auto renewal = windows_maintenance(connection, actor, {{"operation", "renewal.status"}}, false);
            const auto configured = renewal.find("configured");
            const auto state = renewal.find("schedule");
            if (configured != renewal.end() && *configured == true && state != renewal.end() &&
                (*state == "active" || *state == "disabled" || *state == "inconsistent")) {
                append(tls_renewal_setting, *state == "active" ? "on" : "off");
            }
        } catch (const HttpError&) {
            if (!key.empty()) { throw; }
        }
    }
#endif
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
    }
#ifdef _WIN32
    else { set_windows_host(connection, actor, key, value); }
#else
    else if (certificate) {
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
#endif
    return response(200, "{\"saved\":true}");
}

} // namespace dc24h::api::accounts_detail

#ifdef _WIN32
namespace dc24h::api {

AccountHandler stage4_adc_owner_host_handler(database::Options options) {
    return [options = std::move(options)](const Request& request) {
        if (request.target != webadmin_host_path) { return response(404, R"({"error":"not_found"})"); }
        try { return accounts_detail::webadmin_host(request, options); }
        catch (const accounts_detail::HttpError& error) {
            return response(error.status, "{\"error\":" + accounts_detail::json_string(error.key) + "}");
        } catch (const database::Error& error) {
            return response(503, error.outcome_unknown() ? R"({"error":"outcome_unknown"})" : R"({"error":"unavailable"})");
        } catch (const configuration::WriteOutcomeUnknown&) { return response(503, R"({"error":"outcome_unknown"})"); }
        catch (...) { return response(503, R"({"error":"unavailable"})"); }
    };
}

} // namespace dc24h::api
#endif
