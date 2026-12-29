#include "local_admin.hpp"
#include "private_pipe.hpp"
#include "scm_status.hpp"
#include "stage4_maintenance.hpp"
#include "../../api/accounts/internal.hpp"

namespace dc24h::windows {
namespace {

using namespace api::accounts_detail;
using nlohmann::json;
constexpr std::string_view configuration = "/api/v1/management/configuration";
constexpr std::string_view service = "/api/v1/management/hub/";

std::string service_status() {
    constexpr auto unavailable = R"({"schema":1,"available":false,"error":"scm_unavailable"})";
    const scm::ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager) { return api::response(200, unavailable); }
    const scm::ServiceHandle hub(OpenServiceW(manager.get(), scm::hub_service_name, SERVICE_QUERY_STATUS));
    if (!hub) { return api::response(200, unavailable); }
    const auto status = scm::query(hub.get());
    if (!status) { return api::response(200, unavailable); }
    const auto state = scm::describe(*status);
    if (!state) { return api::response(200, R"({"schema":1,"available":false,"error":"invalid_scm_response"})"); }
    return api::response(200, json{{"schema",1}, {"available",true}, {"unit","dc24h"}, {"load_state","loaded"},
        {"active_state",state->active}, {"sub_state",state->sub}, {"result",scm::result(*status)}}.dump());
}

void require_administrator() {
    alignas(DWORD) BYTE sid[SECURITY_MAX_SID_SIZE]{};
    DWORD size = sizeof sid;
    BOOL elevated{};
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid, &size) ||
        !CheckTokenMembership(nullptr, sid, &elevated) || !elevated) {
        throw std::runtime_error("Local WebAdmin host control requires an elevated Administrator");
    }
}

std::string_view revision(const Fields& fields) {
    const auto value = fields.get("revision");
    if (value.size() != 64 || value.find_first_not_of("0123456789abcdef") != value.npos) { bad(); }
    return value;
}

json payload(const api::Request& request, accounts::Role role) {
    if (request.target.starts_with(service)) {
        const auto operation = std::string_view(request.target).substr(service.size());
        if (operation == "status" && request.method == "GET" && request.body.empty()) {
            return {{"operation", "service.status"}};
        }
        if (request.method != "POST" || (operation != "start" && operation != "stop" && operation != "restart")) { bad(); }
        Fields fields;
        form(request.body, fields);
        fields.exact({"confirm"});
        const auto confirm = operation == "start" ? "START" : operation == "stop" ? "STOP" : "RESTART";
        if (fields.get("confirm") != confirm) { throw HttpError{400, "confirmation_required"}; }
        return {{"operation", "service." + std::string(operation)}};
    }
    if (request.target == configuration && request.method == "GET" && request.body.empty()) {
        return {{"operation", "configuration.read"}};
    }
    if (request.method != "POST") { bad(); }
    const bool validate = request.target == configuration;
    const bool restore = request.target == "/api/v1/management/configuration/restore";
    if (!validate && !restore && request.target != "/api/v1/management/configuration/write") { bad(); }
    Fields fields;
    form(request.body, fields);
    auto data = json{{"operation", validate ? "configuration.validate" : restore ? "configuration.restore" : "configuration.write"},
        {"revision", revision(fields)}};
    const auto confirmation = fields.values.extract("confirm_idle_off");
    if (!confirmation.empty()) {
        if (validate || confirmation.mapped() != "1") { bad(); }
        if (role != accounts::Role::owner) { throw HttpError{403, "owner_required"}; }
        data["confirm_idle_off"] = "1";
    }
    if (restore) { fields.exact({"revision"}); return data; }
    if (fields.values.size() < 2) { bad(); }
    for (const auto& [key, value] : fields.values) {
        if (key == "revision") { continue; }
        if (key != "network_max_connections" && key != "network_idle_timeout" && key != "logging_level" &&
            key != "general_language") { bad(); }
        if (!validate && key == "network_idle_timeout" && value == "0" && role != accounts::Role::owner) {
            throw HttpError{403, "owner_required"};
        }
        data[key] = value;
    }
    return data;
}

std::string read_reply(const json& result, std::string_view operation, accounts::Role role, json& active) {
    const auto& body = result.at("body");
    if (operation == "configuration.validate") {
        const auto error = body.value("error", "");
        if (error == std::string_view("invalid_config")) {
            return api::response(200, R"({"valid":false,"written":false,"restart_required":true})");
        }
        if (result.at("status") == 200) {
            return api::response(200, R"({"valid":true,"written":false,"restart_required":true})");
        }
    }
    if (result.at("status") != 200) {
        if (body.value("error", "") == std::string_view("stale_configuration")) { throw HttpError{409,"stale"}; }
        throw HttpError{503,"service_unavailable"};
    }
    const auto& saved = body.at("values");
    if (active.is_null()) { active = saved; }
    return api::response(200, json{{"schema",2}, {"maintenance",true}, {"read_only",true}, {"restart_required",true},
        {"active_scope","maintenance_process"}, {"hub_active_available",false}, {"revision",body.at("revision")},
        {"can_disable_idle_timeout",role == accounts::Role::owner}, {"saved",saved}, {"active",active},
        {"matches_active",saved == active}}.dump());
}

std::string audited_reply(json data, std::string_view operation, const database::Options& options,
                          std::uint64_t actor, accounts::Role role, std::stop_token stop) {
    const bool hub = operation.starts_with("service.");
    database::Connection connection(options);
    audit::Repository audit(connection);
    const auto at = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const auto event = hub ? audit.begin_service("hub." + std::string(operation.substr(8)), actor, at) :
        audit.begin_configuration(operation, actor, at);
    try {
        const auto result = maintenance::host_operation(std::move(data), stop, true);
        const auto& body = result.at("body");
        const auto succeeded = result.at("status") == 200;
        const auto error = body.value("error", "");
        if (error == std::string_view("outcome_unknown") || error == std::string_view("not_ready_or_unavailable")) {
            throw HttpError{503,"outcome_unknown"};
        }
        if (hub) { audit.finish_service(event, actor, succeeded); }
        else { audit.finish_configuration(event, actor, succeeded); }
        if (succeeded) {
            if (hub) { return api::response(200, body.dump()); }
            return api::response(200, json{{"written",true}, {"restart_required",true},
                {"revision",body.at("revision")}, {"backup_available",body.at("rollback_available")}}.dump());
        }
        if (error == std::string_view("stale_configuration")) { throw HttpError{409,"stale"}; }
        if (error == std::string_view("confirmation_required")) {
            if (role != accounts::Role::owner) { throw HttpError{403,"owner_required"}; }
            throw HttpError{400,"confirmation_required"};
        }
        if (error == std::string_view("invalid_config")) { throw HttpError{422,"invalid_configuration"}; }
        if (result.at("status") == 409) { throw HttpError{409,"service_refused"}; }
        throw HttpError{503,"service_unavailable"};
    } catch (const HttpError&) { throw; }
    catch (...) { throw HttpError{503,"outcome_unknown"}; }
}

} // namespace

api::LocalHostAdministration local_host_administration(database::Options options, std::stop_token stop) {
    require_administrator();
    return [options = std::move(options), stop, active = json{}](
        const api::Request& request, std::uint64_t actor, accounts::Role role) mutable {
        auto data = payload(request, role);
        const auto operation = data.at("operation").get<std::string>();
        if (operation == "service.status") { return service_status(); }
        if (operation == "configuration.read" || operation == "configuration.validate") {
            return read_reply(maintenance::host_operation(std::move(data), stop, true), operation, role, active);
        }
        return audited_reply(std::move(data), operation, options, actor, role, stop);
    };
}

} // namespace dc24h::windows
