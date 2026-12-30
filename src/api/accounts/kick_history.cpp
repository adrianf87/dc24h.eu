#include "internal.hpp"
#include "dc24h/admin/moderation_reason.hpp"

namespace dc24h::api::accounts_detail {

namespace {
std::string kick_json(const audit::KickEvent& event, bool read_note) {
    std::string json = "{\"id\":" + json_string(std::to_string(event.id)) +
        ",\"actor_id\":" + json_string(std::to_string(event.actor)) +
        ",\"target_session\":" + json_string(std::to_string(event.target)) +
        ",\"occurred_at\":" + std::to_string(event.occurred_at) +
        ",\"outcome\":" + json_string(event.outcome) + ",\"result\":" + json_string(event.result) +
        ",\"resolved_at\":" + (event.resolved_at ? std::to_string(*event.resolved_at) : "null") +
        ",\"source\":" + json_string(event.details.source) + ",\"instance\":" + json_string(event.details.instance) +
        ",\"category\":" + json_string(event.details.category) + ",\"reason\":" + json_string(event.details.reason) +
        ",\"rule_version\":" + json_string(event.details.rule_version) +
        ",\"rule_reference\":" + json_string(event.details.rule_reference) +
        ",\"operation_kind\":" + json_string(event.details.operation_kind) +
        ",\"operation_reference\":" + json_string(event.details.operation_reference);
    if (read_note) { json += ",\"staff_note\":" + json_string(event.details.note); }
    return json + "}";
}
}

std::string kick_history(const Fields& fields, database::Connection& connection, Stage4Actor actor) {
    const auto operation = fields.get("operation");
    const auto permission = operation == "kicks.operation" ? security::Permission::revoke_sessions : security::Permission::read_audit;
    if (!security::allows(actor.role, permission)) { throw HttpError{403,"forbidden"}; }
    const bool read_note = security::allows(actor.role, security::Permission::manage_configuration);
    audit::Repository audit(connection);
    if (operation == "kicks.operation") {
        fields.exact({"operation","session_digest","operation_id"});
        const auto id = fields.get("operation_id");
        if (!admin::moderation_operation_id(id)) { bad(); }
        const auto event = audit.kick_operation(actor.account.id, id);
        if (!event) { throw HttpError{404,"not_found"}; }
        return response(200, kick_json(*event, read_note));
    }
    if (operation == "kicks.detail") {
        fields.exact({"operation","session_digest","id"});
        const auto event = audit.kick(number(fields.get("id")));
        if (!event) { throw HttpError{404,"not_found"}; }
        return response(200, kick_json(*event, read_note));
    }
    fields.exact({"operation","session_digest","before","actor","since","until","outcome","source","category"});
    const audit::KickQuery query{number(fields.get("before"),true), number(fields.get("actor"),true),
        static_cast<std::int64_t>(number(fields.get("since"),true)), static_cast<std::int64_t>(number(fields.get("until"),true)),
        fields.get("outcome"), fields.get("source"), fields.get("category")};
    if ((!query.source.empty() && query.source != "adc" && query.source != "webadmin") ||
        (!query.outcome.empty() && query.outcome != "started" && query.outcome != "succeeded" && query.outcome != "failed") ||
        (!query.category.empty() && !admin::moderation_reason(query.category)) ||
        query.since > accounts::max_timestamp || query.until > accounts::max_timestamp ||
        (query.until != 0 && query.until <= query.since)) { bad(); }
    const auto page = audit.kicks(query);
    std::string body = "{\"events\":[";
    for (const auto& event : page.events) {
        if (body.back() != '[') { body += ','; }
        body += kick_json(event, read_note);
    }
    return response(200, body + "],\"next_before\":" +
        (page.next_before ? json_string(std::to_string(*page.next_before)) : "null") + "}");
}

} // namespace dc24h::api::accounts_detail
