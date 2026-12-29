#include "internal.hpp"
#include "dc24h/adc/login.hpp"
#include "dc24h/admin/moderation_reason.hpp"

namespace dc24h::api::accounts_detail {
namespace {
struct Expiry {
    std::optional<bans::Timestamp> end;
    std::uint64_t duration{};
};

Expiry parse_expiry(std::string_view value, bans::Timestamp now) {
    if (value == "permanent") { return {}; }
    if (value.starts_with("duration:")) {
        const auto duration = number(value.substr(9));
        return {bans::expires_after(now, duration), duration};
    }
    if (value.starts_with("until:")) {
        const auto end = static_cast<bans::Timestamp>(number(value.substr(6)));
        if (end <= now || end > accounts::max_timestamp) { bad(); }
        return {end, 0};
    }
    bad();
}

std::string live_ban_error(bans::ErrorKind error) {
    switch (error) {
    case bans::ErrorKind::invalid_input: throw HttpError{400,"invalid_input"};
    case bans::ErrorKind::forbidden: throw HttpError{403,"forbidden"};
    case bans::ErrorKind::stale: throw HttpError{409,"stale"};
    case bans::ErrorKind::conflict: throw HttpError{409,"operation_conflict"};
    case bans::ErrorKind::not_found: throw HttpError{404,"not_found"};
    case bans::ErrorKind::capacity: throw HttpError{409,"ban_capacity"};
    case bans::ErrorKind::approval_required: throw HttpError{409,"approval_required"};
    default: throw HttpError{503,"unavailable"};
    }
}

std::string preview_ban(const Fields& fields, const LiveModerator& live, std::string_view instance) {
    fields.exact({"operation","session_digest","kind","subject","expiry"});
    const auto kind = bans::parse_kind(fields.get("kind"));
    const auto subject = kind ? bans::canonical_subject(*kind, fields.get("subject")) : std::nullopt;
    if (!subject) { bad(); }
    const bans::Directory rule({{*kind, *subject, {}}});
    const auto now = bans::Directory::now();
    const auto expiry = parse_expiry(fields.get("expiry"), now);
    adc::LoginHub::BanImpact impact;
    if (!live([&](adc::LoginHub& hub) { impact = hub.ban_impact(rule); })) { throw HttpError{503,"unavailable"}; }
    const bool ip = *kind == bans::Kind::ip;
    const auto bits = subject->find(':') == std::string::npos ? 32 : 128;
    const auto slash = subject->find('/');
    const auto prefix = slash == std::string::npos ? std::to_string(bits) : subject->substr(slash + 1);
    return response(200, "{\"kind\":" + json_string(bans::kind_key(*kind)) + ",\"subject\":" + json_string(*subject) +
        ",\"family\":" + (ip ? (bits == 32 ? "4" : "6") : "null") + ",\"prefix\":" + (ip ? prefix : "null") +
        ",\"ready\":" + std::to_string(impact.ready) + ",\"logging_in\":" + std::to_string(impact.logging_in) +
        ",\"staff\":" + std::to_string(impact.staff) + ",\"sampled\":" + std::to_string(impact.sampled) +
        ",\"truncated\":" + (impact.truncated ? "true" : "false") +
        ",\"observed_at\":" + std::to_string(impact.observed_at) + ",\"instance\":" + json_string(instance) +
        ",\"expires_at\":" + (expiry.end ? std::to_string(*expiry.end) : "null") + "}");
}

std::string policy_status(const Fields& fields, database::Connection& connection, const LiveModerator& live,
    std::string_view instance, bool degraded) {
    fields.exact({"operation","session_digest","id"});
    const auto id = number(fields.get("id"));
    bans::Repository repository(connection);
    auto snapshot = connection.transaction(database::Snapshot::consistent);
    const auto record = repository.find(id);
    if (!record) { throw HttpError{404,"not_found"}; }
    const auto written = repository.policy_revision(id);
    snapshot.commit();
    adc::LoginHub::BanObservation observation;
    std::optional<bans::Timestamp> applied_before;
    if (!live([&](adc::LoginHub& hub) {
            observation = hub.ban_observation();
            if (record->revoked_at && record->revision > 1) { applied_before = hub.previous_ban_observation(id,record->revision - 1); }
        }) || !observation.directory) {
        throw HttpError{503,"unavailable"};
    }
    const auto revision = observation.directory->policy_revision();
    const auto now = observation.observed_at;
    const auto state = bans::state_at(*record, now);
    const bool active = observation.directory->contains(id, record->revision, now);
    const bool previous = record->revoked_at && observation.directory->contains(id, record->revision - 1, now);
    const bool effective_at_end = state == bans::State::expired && revision >= written;
    const auto applied = active || (((record->revoked_at && !previous) || effective_at_end) && revision >= written);
    return response(200, "{\"ban\":" + ban_record_json(*record) + ",\"state\":" + json_string(bans::state_key(state)) +
        ",\"sql_revision\":" + json_string(std::to_string(written)) +
        ",\"hub_revision\":" + json_string(std::to_string(revision)) +
        ",\"observation\":" + json_string(std::to_string(observation.sequence)) +
        ",\"instance\":" + json_string(instance) + ",\"observed_at\":" + std::to_string(now) +
        ",\"applied_at\":" + std::to_string(observation.applied_at) +
        ",\"previously_applied_at\":" + (applied_before ? std::to_string(*applied_before) : "null") +
        ",\"applied\":" + (applied ? "true" : "false") +
        ",\"active_in_hub\":" + ((active || previous) ? "true" : "false") +
        ",\"degraded\":" + (degraded ? "true" : "false") + "}");
}

std::string session_ban(const Fields& fields, database::Connection& connection, const LiveModerator& live,
    Stage4Actor actor, std::string_view instance) {
    const auto operation = fields.get("operation");
    const bool preparing = operation == "bans.prepare";
    if (preparing) {
        fields.exact({"operation","session_digest","target_session","instance"});
    } else {
        fields.exact({"operation","session_digest","target_session","instance","kind","subject","expiry","reason","operation_id","mode","target_role"});
    }
    const auto session = number(fields.get("target_session"));
    const auto requested_instance = fields.get("instance");
    const auto now = bans::Directory::now();
    const auto id = accounts::AccountId::from_value(actor.account.id);
    if (!id) { throw HttpError{403,"forbidden"}; }
    bans::Service service(connection);
    std::string intent;
    std::string_view operation_id, mode;
    if (!preparing) {
        operation_id = fields.get("operation_id");
        mode = fields.get("mode");
        if (!admin::moderation_operation_id(operation_id) || (mode != "ban" && mode != "cooldown")) { bad(); }
        intent = "session\n" + std::string(requested_instance) + "\n" + std::to_string(session) + "\n" +
            std::string(fields.get("kind")) + "\n" + std::string(fields.get("subject")) + "\n" +
            std::string(fields.get("expiry")) + "\n" + std::string(fields.get("reason")) + "\n" + std::string(mode) + "\n" +
            std::string(fields.get("target_role"));
        if (const auto replay = service.request_result(actor.account.id, {operation_id, intent})) { return ban_write_response(*replay); }
    }
    if (requested_instance != instance) { throw HttpError{409,"stale"}; }
    std::optional<adc::LoginHub::BanTarget> selected;
    if (!live([&](adc::LoginHub& hub) { selected = hub.ban_target({*id, actor.role}, session); })) {
        throw HttpError{503,"unavailable"};
    }
    if (!selected) { throw HttpError{409,"stale_session"}; }
    const auto kind = bans::kind_key(selected->kind);
    if (preparing) {
        return response(200, "{\"kind\":" + json_string(kind) + ",\"subject\":" + json_string(selected->subject) +
            ",\"role\":" + json_string(accounts::role_key(selected->role)) +
            ",\"instance\":" + json_string(instance) + ",\"target_session\":" + json_string(std::to_string(session)) + "}");
    }
    if (fields.get("kind") != kind || fields.get("subject") != selected->subject ||
        fields.get("target_role") != accounts::role_key(selected->role)) { throw HttpError{409,"stale_session"}; }
    const auto expiry = parse_expiry(fields.get("expiry"), now);
    if (mode == "cooldown" && expiry.duration != 120 && expiry.duration != 300 && expiry.duration != 900) { bad(); }
    const auto account = accounts::AccountRepository(connection).find_by_id(*id);
    if (!account || account->revision != actor.account.revision) { throw HttpError{409,"stale"}; }
    const auto record = service.create_authenticated(*account, selected->kind, selected->subject, fields.get("reason"),
        expiry.end, now, bans::Service::Session::webadmin, {operation_id,intent});
    return ban_write_response(record);
}

std::string watch(const Fields& fields, Stage4Actor actor, const LiveModerator& live, bool start) {
    std::string token;
    std::optional<adc::LoginHub::BanWatchReport> report;
    if (start) {
        fields.exact({"operation","session_digest","subject"});
        const auto address = bans::canonical_subject(bans::Kind::ip,fields.get("subject"));
        if (!address) { bad(); }
        token = admin::make_moderation_instance();
        bool started{};
        if (!live([&](adc::LoginHub& hub) { started = hub.start_ban_watch(actor.account.id,token,*address); })) {
            throw HttpError{503,"unavailable"};
        }
        if (!started) { throw HttpError{429,"rate_limited"}; }
    } else {
        fields.exact({"operation","session_digest","token"});
        token = fields.get("token");
    }
    if (!live([&](adc::LoginHub& hub) { report = hub.ban_watch(actor.account.id,token); })) { throw HttpError{503,"unavailable"}; }
    if (!report) { throw HttpError{404,"not_found"}; }
    return response(200, "{\"token\":" + json_string(token) + ",\"attempts\":" + std::to_string(report->attempts) +
        ",\"ready\":" + std::to_string(report->ready) + ",\"refused\":" + std::to_string(report->refused) +
        ",\"start_revision\":" + json_string(std::to_string(report->start_revision)) +
        ",\"latest_revision\":" + json_string(std::to_string(report->latest_revision)) +
        ",\"started_at\":" + std::to_string(report->started_at) + ",\"ends_at\":" + std::to_string(report->ends_at) +
        ",\"partial\":" + (report->partial ? "true" : "false") + ",\"finished\":" + (report->finished ? "true" : "false") + "}");
}
} // namespace

std::string live_bans(const Fields& fields, database::Connection& connection, Stage4Actor actor,
    const LiveModerator& live, std::string_view instance, bool degraded) {
    if (!security::allows(actor.role, security::Permission::ban_users) ||
        !security::allows(actor.role, security::Permission::manage_blocks)) { throw HttpError{403,"forbidden"}; }
    try {
        const auto action = fields.get("operation");
        if (action == "bans.preview") { return preview_ban(fields, live, instance); }
        if (action == "bans.status") { return policy_status(fields, connection, live, instance, degraded); }
        if (action == "bans.prepare" || action == "bans.live.create") { return session_ban(fields, connection, live, actor, instance); }
        if (action == "bans.observe" || action == "bans.observe.status") { return watch(fields,actor,live,action=="bans.observe"); }
        throw HttpError{404,"not_found"};
    } catch (const bans::Error& error) { return live_ban_error(error.kind()); }
}
} // namespace dc24h::api::accounts_detail
