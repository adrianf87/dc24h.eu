#include "stage4_maintenance_audit.hpp"
#include "../../api/accounts/internal.hpp"

namespace dc24h::windows::maintenance {
namespace {
using api::accounts_detail::bad;
using api::accounts_detail::Fields;
using api::accounts_detail::form;
using api::accounts_detail::HttpError;
using api::accounts_detail::number;
using api::accounts_detail::stage4_actor;
using api::accounts_detail::stage4_now;

std::string handle_audit(const api::Request& request, database::Options options) {
    Fields fields;
    form(request.body, fields);
    const auto operation = fields.get("operation");
    const auto action = fields.get("action");
    const bool service = action == "hub.start" || action == "hub.stop" || action == "hub.restart";
    if (!service && action != "configuration.write" && action != "configuration.restore") { bad(); }
    options.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(options.timeout);
    database::Connection connection(options);
    audit::Repository audit(connection);
    if (operation == "begin") {
        fields.exact({"operation", "action", "session_digest"});
        const auto now = stage4_now();
        const auto actor = stage4_actor(connection, fields.get("session_digest"), now);
        if (actor.role != accounts::Role::owner) { throw HttpError{403, "forbidden"}; }
        const auto id = service ? audit.begin_service(action, actor.account.id, now / 1000) :
            audit.begin_configuration(action, actor.account.id, now / 1000);
        return api::response(200, "{\"event\":\"" + std::to_string(id) +
            "\",\"actor\":\"" + std::to_string(actor.account.id) + "\"}");
    }
    if (operation != "finish") { bad(); }
    fields.exact({"operation", "action", "event", "actor", "outcome"});
    const auto outcome = fields.get("outcome");
    if (outcome != "succeeded" && outcome != "failed") { bad(); }
    const auto event = number(fields.get("event"));
    const auto actor = number(fields.get("actor"));
    if (service) { audit.finish_service(event, actor, outcome == "succeeded"); }
    else { audit.finish_configuration(event, actor, outcome == "succeeded"); }
    return api::response(200, R"({"recorded":true})");
}
} // namespace

api::AccountHandler audit_handler(database::Options options) {
    return [options = std::move(options)](const api::Request& request) {
        try { return handle_audit(request, options); }
        catch (const HttpError& error) {
            return api::response(error.status, "{\"error\":" + api::accounts_detail::json_string(error.key) + "}");
        } catch (const std::exception&) {
            return api::response(503, R"({"error":"audit_unavailable"})");
        }
    };
}
} // namespace dc24h::windows::maintenance
