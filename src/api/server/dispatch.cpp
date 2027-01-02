#include "impl.hpp"

namespace dc24h::api {
using namespace server_detail;

std::string Server::Impl::dispatch(const Request& request, int peer_pid, std::string_view& operation) {
    const bool head = request.method == "HEAD";
    if (shutdown.stop_requested() && request.method != "GET" && request.method != "HEAD") {
        operation = "shutdown";
        return response(503, "{\"error\":\"shutting_down\"}\n");
    }
    if (request.target == webadmin_host_path) {
        operation = "webadmin_host";
        if (!accounts || options.webadmin_hub_pid < 2) { return response(404, "{\"error\":\"not_found\"}", head); }
        if (peer_pid != options.webadmin_hub_pid) { return response(403, "{\"error\":\"forbidden\"}", head); }
        return accounts(request);
    }
    if (live_kick && request.target == "/api/v1/stage4/kick") { operation = "kick"; return live_kick(request); }
    if (hub_profile && (request.target == hub_name_path || request.target == stage4_hub_name_path ||
                        request.target == hub_profile_path || request.target == stage4_hub_profile_path ||
                        request.target == stage4_hub_language_path || request.target == stage4_hub_welcome_path ||
                        request.target == stage4_hub_messages_path ||
                        request.target == hub_share_limits_path || request.target == stage4_hub_share_limits_path ||
                        request.target == hub_user_limits_path || request.target == stage4_hub_user_limits_path)) {
        operation = "hub_profile";
        return hub_profile(request);
    }
    if (hublist && (request.target == hublist_path || request.target == hublist_entry_path || request.target == hublist_limit_path ||
                    request.target == stage4_hublist_path || request.target == stage4_hublist_status_path ||
                    request.target == stage4_hublist_entry_path || request.target == stage4_hublist_limit_path)) {
        operation = "hublist";
        return hublist(request);
    }
    if (tls_reload.apply && request.target == "/api/v1/tls/reload") {
        operation = "tls_reload";
        if (!request.body.empty()) { return response(400, "{\"error\":\"bad_request\"}\n"); }
        if (request.method == "GET") {
            if (shutdown.stop_requested() || !status().listeners_started) { return response(503, "{\"error\":\"not_ready\"}\n"); }
            return response(200, "{\"schema\":1,\"hostname\":" + json_text(tls_reload.hostname) +
                ",\"certificate_chain\":" + json_text(tls_reload.certificate_chain) +
                ",\"private_key_path\":" + json_text(tls_reload.private_key) + "}\n");
        }
        if (request.method == "POST") {
            return tls_reload.apply() ? response(200, "{\"status\":\"reloaded\"}\n")
                                      : response(503, "{\"error\":\"tls_reload_refused\"}\n");
        }
        return response(405, "{\"error\":\"method_not_allowed\"}\n", head, "GET, POST");
    }
    // Route the subtree through AccessGate for exact Owner-only status and actions.
    const bool hub_action = request.target.starts_with("/api/v1/management/hub/");
    if (accounts && (request.target == "/api/v1/stage4/identity-summary" || request.target == stage4_admin_path ||
        request.target == "/api/v1/stage4/tls/renewal" ||
        request.target.starts_with("/api/v1/accounts") || request.target == "/api/v1/admin" ||
        request.target == "/api/v1/admin/access" || request.target.starts_with("/api/v1/bans") ||
        request.target == "/api/v1/audit" || request.target == "/api/v1/management" ||
        request.target == "/api/v1/management/authorize" ||
        request.target == "/api/v1/management/configuration" ||
        request.target == "/api/v1/management/configuration/write" ||
        request.target == "/api/v1/management/configuration/restore" || hub_action)) {
        operation = "administration";
        if (hub_action) { operation = "hub_service"; }
        else if (request.target.starts_with("/api/v1/accounts")) { operation = "accounts"; }
        else if (request.target.starts_with("/api/v1/bans")) { operation = "bans"; }
        else if (request.target.starts_with("/api/v1/management/configuration")) { operation = "configuration"; }
        return accounts(request);
    }
    if (request.method != "GET") { return response(405, "{\"error\":\"method_not_allowed\"}\n", head); }
    if (request.target == "/api/v1/health") { operation = "health"; return response(200, "{\"status\":\"ok\"}\n"); }
    // Do not overload the historical API-worker liveness check with a
    // readiness promise. This probe requires an active Core and the
    // complete ADC/ADCS listener set accepting connections.
    if (request.target == "/api/v1/ready") {
        operation = "readiness";
        if (shutdown.stop_requested()) { return response(503, "{\"error\":\"not_ready\"}\n"); }
        const auto snapshot = status();
        return !shutdown.stop_requested() && snapshot.core_running && snapshot.listeners_ready
            ? response(200, "{\"status\":\"ready\"}\n")
            : response(503, "{\"error\":\"not_ready\"}\n");
    }
    if (request.target == "/api/v1/status") { operation = "status"; return status_response(); }
    if (request.target == "/api/v1/users" && users) {
        operation = "users";
        if (shutdown.stop_requested()) { return response(503, "{\"error\":\"shutting_down\"}\n"); }
        const auto body = users_json(users(), live_kick ? moderation_instance : std::string_view{});
        if (shutdown.stop_requested()) { return response(503, "{\"error\":\"shutting_down\"}\n"); }
        return response(200, body);
    }
    return response(404, "{\"error\":\"not_found\"}\n");
}

} // namespace dc24h::api
