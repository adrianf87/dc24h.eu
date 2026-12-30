#include "internal.hpp"
#include "dc24h/admin/moderation_reason.hpp"
#include "dc24h/bans/plans.hpp"
#include "dc24h/text/public_text.hpp"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <set>

namespace dc24h::api::accounts_detail {
namespace {
using Json = nlohmann::json;

bans::Timestamp absolute_expiry(std::string_view value) {
    if (!value.starts_with("until:")) { bad(); }
    const auto end = number(value.substr(6));
    if (end > std::uint64_t(accounts::max_timestamp)) { bad(); }
    return static_cast<bans::Timestamp>(end);
}

std::optional<bans::Timestamp> expiry(std::string_view value, bans::Timestamp now) {
    if (value == "permanent") { return {}; }
    if (value.starts_with("duration:")) { return bans::expires_after(now, number(value.substr(9))); }
    const auto end = absolute_expiry(value);
    if (end <= now) { bad(); }
    return end;
}
Json record_json(const bans::Record& row) { return Json::parse(ban_record_json(row)); }
Json records_json(const std::vector<bans::Record>& records) {
    auto result = Json::array();
    for (const auto& record : records) { result.push_back(record_json(record)); }
    return result;
}
template<class T> Json nullable(std::optional<T> value) { return value ? Json(*value) : Json(nullptr); }
Json nullable_id(std::optional<std::uint64_t> id) { return id ? Json(std::to_string(*id)) : Json(nullptr); }
std::string reply(Json value) { return response(200, value.dump()); }

accounts::StoredAccount current_actor(database::Connection& connection, Stage4Actor actor) {
    const auto id = accounts::AccountId::from_value(actor.account.id);
    const auto stored = id ? accounts::AccountRepository(connection).find_by_id(*id) : std::nullopt;
    if (!stored || stored->revision != actor.account.revision) { throw HttpError{409,"stale"}; }
    return *stored;
}
std::string_view key(const Fields& fields) {
    const auto value = fields.get("operation_id");
    if (!admin::moderation_operation_id(value)) { bad(); }
    return value;
}
[[noreturn]] void reject(bans::ErrorKind error) {
    switch (error) {
    case bans::ErrorKind::invalid_input: bad();
    case bans::ErrorKind::forbidden: throw HttpError{403,"forbidden"};
    case bans::ErrorKind::not_found: throw HttpError{404,"not_found"};
    case bans::ErrorKind::stale: throw HttpError{409,"stale"};
    case bans::ErrorKind::conflict: throw HttpError{409,"operation_conflict"};
    case bans::ErrorKind::capacity: throw HttpError{409,"ban_capacity"};
    case bans::ErrorKind::approval_required: throw HttpError{409,"approval_required"};
    default: throw HttpError{503,"unavailable"};
    }
}

Json serialize(const bans::Plan& plan) {
    return {{"id",std::to_string(plan.id)},{"actor",std::to_string(plan.actor)},{"revision",std::to_string(plan.revision)},
        {"kind",bans::kind_key(plan.kind)},{"subject",plan.subject},{"reason",plan.reason},{"state",plan.state},
        {"issued_at",plan.issued_at},{"proposal_until",plan.proposal_until},{"starts_at",nullable(plan.starts_at)},
        {"ends_at",nullable(plan.ends_at)},{"duration_seconds",nullable(plan.duration)},{"reviewer",nullable_id(plan.reviewer)},
        {"ban_id",nullable_id(plan.result)},{"requires_approval",plan.requires_approval}};
}
std::string plans(const Fields& fields, database::Connection& connection, Stage4Actor actor, std::string_view operation,
    bans::Timestamp now, bool& written) {
    bans::Plans plans(connection);
    if (operation == "bans.plans") {
        fields.exact({"operation","session_digest","before"});
        const auto entries = plans.list(number(fields.get("before"), true));
        auto rows = Json::array();
        for (const auto& plan : entries) {
            if (rows.size() == bans::Repository::page_size) { break; }
            rows.push_back(serialize(plan));
        }
        const auto next = entries.size() > rows.size() ? Json(rows.back().at("id")) : Json(nullptr);
        return reply({{"plans",std::move(rows)},{"next_before",next},{"require_approval",plans.approval_enabled()}});
    }
    const auto stored = current_actor(connection, actor);
    if (operation == "bans.approval.set") {
        fields.exact({"operation","session_digest","enabled"});
        const auto enabled = fields.get("enabled");
        if (enabled != "0" && enabled != "1") { bad(); }
        plans.set_approval(stored, enabled == "1");
        written = true;
        return reply({{"require_approval",enabled == "1"}});
    }
    if (operation == "bans.plan.decide") {
        fields.exact({"operation","session_digest","id","revision","decision"});
        const auto result = plans.decide(stored, number(fields.get("id")), number(fields.get("revision")), fields.get("decision"), now);
        written = true;
        return reply(serialize(result));
    }
    if (operation != "bans.plan.submit") { throw HttpError{404,"not_found"}; }
    fields.exact({"operation","session_digest","operation_id","kind","subject","reason","expiry","starts_at"});
    const auto kind = bans::parse_kind(fields.get("kind"));
    const auto start = number(fields.get("starts_at"), true);
    const auto term = fields.get("expiry");
    const auto duration = term.starts_with("duration:") ? std::optional{number(term.substr(9))} : std::nullopt;
    if (!kind || start > std::uint64_t(accounts::max_timestamp)) { bad(); }
    const auto end = duration || term == "permanent" ? std::nullopt : std::optional{absolute_expiry(term)};
    const bans::Proposal proposal{*kind, fields.get("subject"), fields.get("reason"), end};
    const auto result = plans.submit(stored, key(fields), proposal,
        start ? std::optional{static_cast<bans::Timestamp>(start)} : std::nullopt,duration,now);
    written = true;
    return reply(serialize(result));
}

struct Draft {
    bans::Kind kind;
    std::string subject, reason, expiry;
};
Json batch(const Fields& fields, database::Connection& connection, Stage4Actor actor, std::string_view operation,
    bans::Timestamp now, bool& written) {
    const bool importer = operation == "bans.import" || operation == "bans.import.preview";
    const bool preview = operation == "bans.batch.preview" || operation == "bans.import.preview";
    if (importer && actor.role != accounts::Role::owner) { throw HttpError{403,"forbidden"}; }
    if (preview) { fields.exact({"operation","session_digest","entries"}); }
    else { fields.exact({"operation","session_digest","operation_id","entries"}); }
    const auto entries = Json::parse(fields.get("entries"), nullptr, false);
    if (!entries.is_array() || entries.empty() || entries.size() > bans::max_ban_batch) { bad(); }
    auto rows = Json::array();
    std::vector<Draft> drafts;
    std::set<std::pair<bans::Kind,std::string>> unique;
    for (const auto& entry : entries) {
        std::string state = "invalid";
        try {
            if (!entry.is_object() || entry.size() != 4) { bad(); }
            const auto kind = bans::parse_kind(entry.at("kind").get<std::string>());
            const auto normalized = kind ? bans::canonical_subject(*kind, entry.at("subject").get<std::string>()) : std::nullopt;
            const auto reason = entry.at("reason").get<std::string>();
            const auto term = entry.at("expiry").get<std::string>();
            if (!normalized || reason.empty() || reason.size() > 256 || !text::valid_public_text(reason) ||
                (!importer && *kind == bans::Kind::ip)) { bad(); }
            if (preview && term.starts_with("until:") && number(std::string_view(term).substr(6)) <= std::uint64_t(now)) {
                state = "expired";
            } else {
                if (preview) { (void)expiry(term, now); }
                if (!unique.emplace(*kind,*normalized).second) { state = "duplicate"; }
                else if (preview && *kind == bans::Kind::account &&
                    !connection.scalar("SELECT MAX(id) FROM dc24h_accounts WHERE id=?", {*normalized})) { state = "missing_account"; }
                else {
                    state = "ready";
                    drafts.push_back({*kind,*normalized,reason,term});
                }
            }
            rows.push_back({{"kind",kind ? bans::kind_key(*kind) : ""},{"subject",normalized.value_or("")},
                {"reason",reason},{"expiry",term},{"state",state}});
        } catch (const HttpError&) { rows.push_back({{"state",state}}); }
          catch (const bans::Error& error) {
            if (error.kind() != bans::ErrorKind::invalid_input) { throw; }
            rows.push_back({{"state",state}});
        }
          catch (const Json::exception&) { rows.push_back({{"state",state}}); }
    }
    if (preview) {
        const auto active = connection.scalar(
            "SELECT COUNT(*) FROM dc24h_bans WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)",
            {std::to_string(now)});
        return {{"rows",std::move(rows)},{"active",active.value_or("0")},{"capacity",bans::max_active_bans}};
    }
    if (drafts.size() != entries.size()) { bad(); }
    const auto identity = std::string(operation) + "\n" + rows.dump();
    // Store a bounded fixed-size binding, even when the approved import contains Unicode text.
    std::array<unsigned char, 32> digest{};
    unsigned size{};
    if (EVP_Digest(identity.data(), identity.size(), digest.data(), &size, EVP_sha256(), nullptr) != 1 || size != digest.size()) {
        throw HttpError{503,"unavailable"};
    }
    const std::string intent(reinterpret_cast<const char*>(digest.data()), digest.size());
    const bans::RequestKey request{key(fields), intent};
    bans::Service service(connection);
    if (const auto replay = service.request_results(actor.account.id, request); !replay.empty()) {
        return {{"bans", records_json(replay)}, {"observed_at", now}};
    }

    std::vector<bans::Proposal> proposals;
    for (const auto& draft : drafts) {
        const auto end = expiry(draft.expiry, now);
        if (draft.kind == bans::Kind::account &&
            !connection.scalar("SELECT MAX(id) FROM dc24h_accounts WHERE id=?", {draft.subject})) { bad(); }
        proposals.push_back({draft.kind, draft.subject, draft.reason, end});
    }
    const auto saved = service.change_authenticated(current_actor(connection, actor), proposals, {}, now, request);
    written = true;
    return {{"bans",records_json(saved)},{"observed_at",now}};
}

std::string correct(const Fields& fields, database::Connection& connection, Stage4Actor actor, bans::Timestamp now, bool& written) {
    fields.exact({"operation","session_digest","id","revision","mode","new_kind","subject","reason","expiry","operation_id"});
    const auto previous_id = number(fields.get("id"));
    const auto revision = number(fields.get("revision"));
    const auto kind = bans::parse_kind(fields.get("new_kind"));
    const auto subject = kind ? bans::canonical_subject(*kind, fields.get("subject")) : std::nullopt;
    const auto mode = fields.get("mode");
    const auto term = fields.get("expiry");
    const auto reason = fields.get("reason");
    if (!subject) { bad(); }
    const auto intent = "replace\n" + std::to_string(previous_id) + "\n" + std::to_string(revision) + "\n" +
        std::string(mode) + "\n" + std::string(bans::kind_key(*kind)) + "\n" + *subject + "\n" + std::string(term) + "\n" + std::string(reason);
    const bans::RequestKey request{key(fields),intent};
    bans::Service service(connection);
    if (const auto replay = service.request_result(actor.account.id, request)) { return ban_write_response(*replay); }
    const auto previous = bans::Repository(connection).find(previous_id);
    if (!previous || previous->revision != revision || previous->revoked_at) { throw HttpError{409,"stale"}; }
    const auto end = expiry(term, now);
    const bool same_subject = previous->kind == *kind && previous->subject == *subject;
    const bool shorter = end && (!previous->expires_at || *end < *previous->expires_at);
    const bool longer = previous->expires_at && (!end || *previous->expires_at < *end);
    const bool narrowed = previous->kind == bans::Kind::ip && (*kind != bans::Kind::ip ||
        bans::narrower_address(previous->subject, *subject));
    if ((mode == "shorten" && !(same_subject && shorter)) || (mode == "extend" && !(same_subject && longer)) ||
        (mode == "narrow" && !(narrowed && !longer)) ||
        (mode == "reason" && !(same_subject && end == previous->expires_at && reason != previous->reason)) ||
        (mode != "shorten" && mode != "extend" && mode != "narrow" && mode != "reason")) { bad(); }
    const bans::Proposal proposal{*kind,*subject,reason,end};
    const auto result = service.change_authenticated(current_actor(connection,actor), std::span(&proposal,1), previous, now, request);
    written = true;
    return ban_write_response(result.front());
}
} // namespace

std::string ban_decisions(const Fields& fields, database::Connection& connection, Stage4Actor actor, bool& written) {
    if (!security::allows(actor.role, security::Permission::ban_users) ||
        !security::allows(actor.role, security::Permission::manage_blocks)) { throw HttpError{403,"forbidden"}; }
    const auto operation = fields.get("operation");
    const auto now = bans::Directory::now();
    try {
        if (operation == "bans.plans" || operation.starts_with("bans.plan.") || operation == "bans.approval.set") {
            return plans(fields, connection, actor, operation, now, written);
        }
        if (operation == "bans.replace") { return correct(fields, connection, actor, now, written); }
        if (operation == "bans.batch" || operation == "bans.batch.preview" || operation == "bans.import" ||
            operation == "bans.import.preview") { return reply(batch(fields,connection,actor,operation,now,written)); }
        if (operation == "bans.batch.result") {
            fields.exact({"operation","session_digest","operation_id"});
            const auto rows = bans::Service(connection).request_results(actor.account.id,{key(fields),{}});
            if (rows.empty()) { throw HttpError{404,"not_found"}; }
            return reply({{"bans",records_json(rows)},{"observed_at",now}});
        }
        if (operation == "bans.overlaps") {
            fields.exact({"operation","session_digest","id"});
            const auto record = bans::Repository(connection).find(number(fields.get("id")));
            if (!record) { throw HttpError{404,"not_found"}; }
            const auto successor = connection.scalar("SELECT MAX(new_id) FROM dc24h_ban_replacements WHERE old_id=?", {std::to_string(record->id)});
            const auto previous = connection.scalar("SELECT MAX(old_id) FROM dc24h_ban_replacements WHERE new_id=?", {std::to_string(record->id)});
            return reply({{"bans",records_json(bans::Repository(connection).overlaps(*record,now))},
                {"replaces",nullable(previous)},{"successor",nullable(successor)}});
        }
        if (operation == "bans.latest") {
            fields.exact({"operation","session_digest"});
            const auto id = connection.scalar(
                "SELECT MAX(id) FROM dc24h_bans WHERE created_by=? AND revoked_at IS NULL", {std::to_string(actor.account.id)});
            const auto record = id ? bans::Repository(connection).find(number(*id)) : std::nullopt;
            if (!record) { throw HttpError{404,"not_found"}; }
            return ban_write_response(*record);
        }
        throw HttpError{404,"not_found"};
    } catch (const bans::Error& error) { reject(error.kind()); }
}

} // namespace dc24h::api::accounts_detail
