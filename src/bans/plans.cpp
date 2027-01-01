#include "dc24h/bans/plans.hpp"
#include "dc24h/admin/moderation_reason.hpp"
#include "dc24h/security/moderation.hpp"

#include <algorithm>
#include <charconv>
#include <limits>
#include <utility>

namespace dc24h::bans {
namespace {
constexpr auto fields = "id,actor_id,revision,operation_id,kind,subject,reason,state,issued_at,proposal_until,"
    "starts_at,ends_at,duration_seconds,reviewer_id,ban_id,requires_approval";
constexpr database::QueryLimits plan_limits{17,16,256,24576};
[[noreturn]] void fail(ErrorKind error) { throw Error(error); }

std::uint64_t numeric(const database::Cell& value) {
    std::uint64_t result{};
    if (!value) { fail(ErrorKind::invalid_record); }
    const auto [end,error] = std::from_chars(value->data(), value->data() + value->size(), result);
    if (error != std::errc{} || end != value->data() + value->size() ||
        result > std::uint64_t(std::numeric_limits<std::int64_t>::max())) { fail(ErrorKind::invalid_record); }
    return result;
}
template<class T> std::optional<T> optional_number(const database::Cell& value) {
    return value ? std::optional{static_cast<T>(numeric(value))} : std::nullopt;
}
template<class T> database::Parameter parameter(std::optional<T> value) {
    return value ? database::Parameter{*value} : database::Parameter{nullptr};
}
Plan decode(const database::Row& row) {
    if (row.size() != 16 || !row[3] || !row[4] || !row[5] || !row[6] || !row[7] ||
        !admin::moderation_operation_id(*row[3])) { fail(ErrorKind::invalid_record); }
    const auto kind = parse_kind(*row[4]);
    if (!kind || canonical_subject(*kind, *row[5]) != row[5]) { fail(ErrorKind::invalid_record); }
    return {numeric(row[0]), numeric(row[1]), numeric(row[2]), *row[3], *kind, *row[5], *row[6], *row[7],
        static_cast<Timestamp>(numeric(row[8])), static_cast<Timestamp>(numeric(row[9])),
        optional_number<Timestamp>(row[10]), optional_number<Timestamp>(row[11]), optional_number<std::uint64_t>(row[12]),
        optional_number<std::uint64_t>(row[13]), optional_number<std::uint64_t>(row[14]), numeric(row[15]) == 1};
}

// Activation and decisions hold the same lock, including the write of the activation receipt.
class WorkflowLock {
public:
    explicit WorkflowLock(database::Connection& connection, bool allow_busy = false) : connection_(connection) {
        auto key = connection_.scalar("SELECT CONCAT('dc24h:plans:',LEFT(SHA2(DATABASE(),256),40))");
        if (!key) { fail(ErrorKind::stale); }
        const auto acquired = connection_.scalar("SELECT GET_LOCK(?,0)", {*key});
        if (acquired == "1") { name_ = std::move(*key); }
        else if (!allow_busy || acquired != "0") { fail(ErrorKind::stale); }
    }
    ~WorkflowLock() {
        if (!owns_lock()) { return; }
        try { (void)connection_.scalar("SELECT RELEASE_LOCK(?)", {name_}); } catch (...) {}
    }
    [[nodiscard]] bool owns_lock() const noexcept { return !name_.empty(); }
    WorkflowLock(const WorkflowLock&) = delete;
    WorkflowLock& operator=(const WorkflowLock&) = delete;
private:
    database::Connection& connection_;
    std::string name_;
};

std::optional<accounts::StoredAccount> load_actor(database::Connection& connection, std::uint64_t id) {
    const auto key = accounts::AccountId::from_value(id);
    return key ? accounts::AccountRepository(connection).find_by_id(*key) : std::nullopt;
}
void require_staff(const accounts::StoredAccount& actor) {
    if (actor.account.status() != accounts::Status::active ||
        !security::allows(actor.account.role(), security::Permission::ban_users) ||
        !security::allows(actor.account.role(), security::Permission::manage_blocks)) { fail(ErrorKind::forbidden); }
}
void require_current_actor(database::Connection& connection, const accounts::StoredAccount& actor) {
    if (accounts::AccountRepository(connection).locked_in_transaction(actor.account.id()) != actor) {
        fail(ErrorKind::stale);
    }
}
void require_target(database::Connection& connection, const accounts::StoredAccount& actor, Kind kind, std::string_view subject) {
    require_staff(actor);
    std::uint64_t account_id{};
    if (kind == Kind::account) { account_id = account_subject(subject).value_or(0); }
    else if (kind == Kind::cid) {
        const auto linked = connection.scalar("SELECT MAX(account_id) FROM dc24h_account_identities WHERE cid=?", {std::string(subject)});
        if (linked) { account_id = numeric(linked); }
    }
    if (account_id) {
        const auto target = load_actor(connection, account_id);
        if (!target) { fail(ErrorKind::not_found); }
        if (!security::outranks(actor.account.role(), target->account.role())) { fail(ErrorKind::forbidden); }
    }
}
} // namespace

std::vector<Plan> Plans::list(std::uint64_t before) {
    const auto sql = std::string("SELECT ") + fields + " FROM dc24h_ban_plans" +
        (before ? " WHERE id<?" : "") + " ORDER BY id DESC LIMIT 17";
    const auto rows = connection_.query(sql, before ? database::Parameters{before} : database::Parameters{}, plan_limits);
    std::vector<Plan> plans;
    for (const auto& row : rows.rows) { plans.push_back(decode(row)); }
    return plans;
}
std::optional<Plan> Plans::find(std::uint64_t id) {
    const auto rows = connection_.query(std::string("SELECT ") + fields + " FROM dc24h_ban_plans WHERE id=?", {id}, plan_limits);
    return rows.rows.empty() ? std::nullopt : std::optional{decode(rows.rows.front())};
}
bool Plans::approval_enabled() {
    return connection_.scalar("SELECT MAX(require_approval) FROM dc24h_moderation_settings WHERE id=1") == "1";
}
void Plans::set_approval(const accounts::StoredAccount& actor, bool enabled) {
    if (actor.account.role() != accounts::Role::owner || actor.account.status() != accounts::Status::active) {
        fail(ErrorKind::forbidden);
    }
    auto transaction = connection_.transaction();
    require_current_actor(connection_, actor);
    (void)connection_.execute_prepared("INSERT INTO dc24h_moderation_settings(id,require_approval) VALUES (1,?) "
        "ON DUPLICATE KEY UPDATE require_approval=VALUES(require_approval)", {std::uint64_t(enabled)});
    transaction.commit();
}
Plan Plans::submit(const accounts::StoredAccount& actor, std::string_view key, const Proposal& proposal,
    std::optional<Timestamp> start, std::optional<std::uint64_t> duration, Timestamp now) {
    const auto subject = canonical_subject(proposal.kind, proposal.subject);
    if (!subject || !admin::moderation_operation_id(key) || (start && (duration || !proposal.expires_at || proposal.kind == Kind::ip))) {
        fail(ErrorKind::invalid_input);
    }
    require_staff(actor);
    WorkflowLock lock(connection_);
    const auto actor_id = actor.account.id().value();
    const auto prior = connection_.scalar("SELECT MAX(id) FROM dc24h_ban_plans WHERE actor_id=? AND operation_id=?",
        {std::to_string(actor_id), std::string(key)});
    if (prior) {
        auto plan = find(numeric(prior));
        if (!plan || plan->kind != proposal.kind || plan->subject != *subject || plan->reason != proposal.reason ||
            plan->starts_at != start || plan->ends_at != proposal.expires_at || plan->duration != duration) { fail(ErrorKind::conflict); }
        return *plan;
    }
    require_target(connection_, actor, proposal.kind, *subject);
    if (start && (*start <= now || *start >= *proposal.expires_at)) { fail(ErrorKind::invalid_input); }
    if (duration && proposal.expires_at) { fail(ErrorKind::invalid_input); }
    const auto at = start.value_or(now);
    const auto end = duration ? std::optional{expires_after(now, *duration)} : proposal.expires_at;
    try { validate({1,proposal.kind,*subject,std::string(proposal.reason),at,end,actor_id,{},{},1}); }
    catch (const Error&) { fail(ErrorKind::invalid_input); }
    const bool approval = !start || (approval_enabled() && high_impact(proposal.kind, *subject, end, at));
    const auto until = start ? *end : std::min(expires_after(now, 86400), end.value_or(accounts::max_timestamp));
    auto transaction = connection_.transaction();
    require_current_actor(connection_, actor);
    const auto result = connection_.execute_prepared(
        "INSERT INTO dc24h_ban_plans(actor_id,operation_id,kind,subject,reason,issued_at,starts_at,ends_at,"
        "duration_seconds,proposal_until,requires_approval) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        {actor_id,std::string(key),std::string(kind_key(proposal.kind)),*subject,std::string(proposal.reason),now,
         parameter(start),parameter(proposal.expires_at),parameter(duration),until,std::uint64_t(approval)});
    auto plan = find(result.insert_id);
    if (!plan) { fail(ErrorKind::invalid_record); }
    transaction.commit();
    return std::move(*plan);
}
Plan Plans::settle(Plan plan, std::string_view state, std::optional<std::uint64_t> result) {
    const auto update = connection_.execute_prepared(
        "UPDATE dc24h_ban_plans SET state=?,ban_id=?,revision=revision+1 WHERE id=? AND revision=?",
        {std::string(state),parameter(result),plan.id,plan.revision});
    if (update.affected_rows != 1) { fail(ErrorKind::stale); }
    ++plan.revision;
    plan.state = state;
    plan.result = result;
    return plan;
}

std::optional<Plan> Plans::reconcile(const Plan& plan, RequestKey key) {
    try {
        if (const auto receipt = Service(connection_).request_result(plan.actor, key)) {
            return settle(plan, "active", receipt->id);
        }
    } catch (const Error& error) {
        if (error.kind() != ErrorKind::conflict) { throw; }
        return settle(plan, "refused");
    }
    return std::nullopt;
}

Plan Plans::activate(Plan plan, Timestamp now) {
    const auto identity = "plan:" + std::to_string(plan.id);
    Service service(connection_);
    const RequestKey key{plan.operation_id, identity};
    if (auto resolved = reconcile(plan, key)) { return std::move(*resolved); }
    if (now >= plan.proposal_until || (plan.ends_at && now >= *plan.ends_at)) {
        return settle(plan, plan.starts_at ? "missed" : "expired");
    }
    if ((!plan.starts_at && !plan.reviewer) || (plan.starts_at && now < *plan.starts_at) ||
        (plan.requires_approval && !plan.reviewer)) { return plan; }
    const auto actor = load_actor(connection_, plan.actor);
    const auto reviewer = plan.reviewer ? load_actor(connection_, *plan.reviewer) : std::nullopt;
    if (!actor || (plan.reviewer && !reviewer)) { return settle(std::move(plan), "refused"); }
    const Proposal proposal{plan.kind, plan.subject, plan.reason,
        plan.duration ? std::optional{expires_after(now, *plan.duration)} : plan.ends_at};
    try {
        const auto saved = service.change_authenticated(*actor, std::span(&proposal, 1), {}, now, key, reviewer);
        return settle(std::move(plan), "active", saved.front().id);
    } catch (const Error& error) {
        if (error.kind() == ErrorKind::capacity) { return settle(std::move(plan), "capacity"); }
        if (error.kind() == ErrorKind::approval_required && !plan.requires_approval) {
            (void)connection_.execute_prepared(
                "UPDATE dc24h_ban_plans SET requires_approval=1,revision=revision+1 WHERE id=?", {plan.id});
            plan.requires_approval = true;
            ++plan.revision;
            return plan;
        }
        if (error.kind() == ErrorKind::forbidden || error.kind() == ErrorKind::not_found || error.kind() == ErrorKind::invalid_input) {
            return settle(std::move(plan), "refused");
        }
        throw;
    }
}
Plan Plans::decide(const accounts::StoredAccount& actor, std::uint64_t id, std::uint64_t revision,
    std::string_view decision, Timestamp now) {
    require_staff(actor);
    WorkflowLock lock(connection_);
    auto plan = find(id);
    if (!plan) { fail(ErrorKind::not_found); }
    if (plan->revision != revision || plan->state != "pending") { fail(ErrorKind::stale); }
    const auto actor_id = actor.account.id().value();
    const auto key = "plan:" + std::to_string(plan->id);
    if (auto resolved = reconcile(*plan, {plan->operation_id,key})) { return std::move(*resolved); }
    std::string_view terminal_state;
    if (decision == "cancel") {
        if (plan->actor != actor_id && actor.account.role() != accounts::Role::owner) { fail(ErrorKind::forbidden); }
        terminal_state = "canceled";
    } else {
        if (plan->actor == actor_id || plan->reviewer || now >= plan->proposal_until) { fail(ErrorKind::forbidden); }
        const auto original = load_actor(connection_, plan->actor);
        if (!original) { fail(ErrorKind::forbidden); }
        require_target(connection_, actor, plan->kind, plan->subject);
        require_target(connection_, *original, plan->kind, plan->subject);
        if (decision == "return") { terminal_state = "returned"; }
        else if (decision != "approve") { fail(ErrorKind::invalid_input); }
    }
    auto transaction = connection_.transaction();
    require_current_actor(connection_, actor);
    if (!terminal_state.empty()) {
        auto result = settle(std::move(*plan), terminal_state);
        transaction.commit();
        return result;
    }
    const auto updated = connection_.execute_prepared(
        "UPDATE dc24h_ban_plans SET reviewer_id=?,revision=revision+1 WHERE id=? AND revision=? AND reviewer_id IS NULL",
        {actor_id,id,revision});
    if (updated.affected_rows != 1) { fail(ErrorKind::stale); }
    // Activation owns its own transaction and revalidates both accounts.
    transaction.commit();
    ++plan->revision;
    plan->reviewer = actor_id;
    return activate(std::move(*plan), now);
}
bool Plans::activate_due(Timestamp now) {
    constexpr std::size_t batch_size = 4;
    auto due = connection_.query("SELECT id FROM dc24h_ban_plans WHERE state='pending' AND proposal_until>? "
        "AND (NOT requires_approval OR reviewer_id IS NOT NULL) "
        "AND (starts_at<=? OR (starts_at IS NULL AND reviewer_id IS NOT NULL)) "
        "ORDER BY proposal_until,id LIMIT ?",
        {now, now, std::uint64_t(batch_size)}, {batch_size, 1, 32, batch_size * 32});
    // Reserve room to close overdue plans even when all activation slots are busy.
    const auto expiry_slots = std::max(std::size_t{1}, batch_size - due.rows.size());
    auto overdue = connection_.query("SELECT id FROM dc24h_ban_plans WHERE state='pending' AND proposal_until<=? "
        "ORDER BY proposal_until,id LIMIT ?",
        {now, std::uint64_t(expiry_slots)}, {expiry_slots, 1, 32, expiry_slots * 32});
    if (due.rows.empty() && overdue.rows.empty()) { return true; }
    if (due.rows.size() + overdue.rows.size() > batch_size) { due.rows.pop_back(); }
    WorkflowLock lock(connection_, /* allow_busy */ true);
    if (!lock.owns_lock()) { return false; }
    // A competing ban write can defer activation. Settle the reserved expiry work first.
    for (const auto* batch : {&overdue, &due}) {
        for (const auto& row : batch->rows) {
            auto plan = find(numeric(row.front()));
            if (plan && plan->state == "pending") { (void)activate(std::move(*plan), now); }
        }
    }
    return true;
}

} // namespace dc24h::bans
