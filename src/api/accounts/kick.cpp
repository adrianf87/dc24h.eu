#include "internal.hpp"
#include "dc24h/adc/login.hpp"
#include "dc24h/admin/moderation_reason.hpp"
#include "dc24h/text/public_text.hpp"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>

namespace dc24h::api {
using namespace accounts;
using namespace accounts_detail;

namespace {
using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;
constexpr auto delayed_kick_wait = std::chrono::seconds(20);

struct KickSpec {
    std::uint64_t target{};
    audit::KickDetails details;
};

[[noreturn]] void reject_kick(std::string_view result) {
    if (result == "forbidden") { throw HttpError{403,"forbidden"}; }
    if (result == "session_ended") { throw HttpError{404,"stale_session"}; }
    if (result == "already_closing") { throw HttpError{409,"already_closing"}; }
    if (result == "rate_limited") { throw HttpError{429,"rate_limited"}; }
    if (result == "invalid_reason") { bad(); }
    if (result == "stale" || result == "canceled") { throw HttpError{409,"stale"}; }
    if (result == "condition" || result == "redirect_stale") { throw HttpError{409,"stale_session"}; }
    if (result == "unavailable") { throw HttpError{503,"unavailable"}; }
    throw HttpError{503,"outcome_unknown"};
}

std::string kick_result(const audit::KickEvent& event, bool saved) {
    if (event.result != "closing") { reject_kick(event.result); }
    if (event.details.operation.empty()) { return response(200,R"({"kicked":true})"); }
    return response(200, Json{{"kicked",true},{"audit_id",std::to_string(event.id)},{"audit_saved",saved}}.dump());
}

admin::VerifiedKickActor authorized(database::Connection& connection, Stage4Actor actor) {
    const auto id = AccountId::from_value(actor.account.id);
    const auto duty = bans::Repository(connection).duty(actor.account.id);
    if (!id || !security::allows(actor.role, security::Permission::revoke_sessions) ||
        (duty && !duty->allows("webadmin",{},{},bans::Directory::now()))) { throw HttpError{403,"forbidden"}; }
    return {*id,actor.role};
}

bool identical(const audit::KickEvent& event, const KickSpec& spec) {
    const auto& a = event.details;
    const auto& b = spec.details;
    return event.target == spec.target && a.source == b.source && a.instance == b.instance &&
        a.operation == b.operation && a.category == b.category && a.reason == b.reason && a.note == b.note &&
        a.rule_version == b.rule_version && a.rule_reference == b.rule_reference &&
        a.operation_kind == b.operation_kind && a.operation_reference == b.operation_reference;
}

KickSpec specification(const Fields& fields, std::uint64_t target, std::string operation_id,
    bool detailed, std::string mode, std::string reference = {}) {
    const auto reason = fields.get("reason");
    const auto category = detailed ? fields.get("category") : "other";
    const auto note = detailed ? fields.get("staff_note") : std::string_view{};
    const auto rule = fields.values.contains("rule_reference") ? fields.get("rule_reference") : std::string_view{};
    if (fields.get("confirm") != "KICK" || reason.size() > admin::max_kick_reason_bytes ||
        !text::valid_public_text(reason) || !admin::moderation_reason(category) ||
        note.size() > 512 || !text::valid_public_text(note) || rule.size() > 64 || !text::valid_public_text(rule) ||
        (detailed && !admin::moderation_operation_id(operation_id))) { bad(); }
    return {target, {"webadmin", std::string(fields.get("instance")), std::move(operation_id),
        std::string(category),std::string(reason),std::string(note),{}, {},
        rule.empty() && category != "hub_rules" ? "" : "1", std::string(rule),std::move(mode),std::move(reference)}};
}

std::pair<audit::KickEvent,bool> prepare(database::Connection& connection, Stage4Actor actor, KickSpec spec,
    std::string_view instance, const LiveModerator& live, Clock::time_point* last_request = nullptr) {
    const auto verifier = authorized(connection,actor);
    if (!spec.details.note.empty() && !security::allows(actor.role,security::Permission::manage_configuration)) {
        throw HttpError{403,"forbidden"};
    }
    audit::Repository audit(connection);
    if (!spec.details.operation.empty()) {
        if (auto existing = audit.kick_operation(actor.account.id,spec.details.operation)) {
            if (!identical(*existing,spec)) { throw HttpError{409,"operation_conflict"}; }
            return {std::move(*existing),false};
        }
    }
    if (spec.details.instance != instance) { throw HttpError{409,"stale_session"}; }
    if (last_request) {
        const auto now = Clock::now();
        if (*last_request != Clock::time_point{} && now - *last_request < std::chrono::seconds(1)) {
            throw HttpError{429,"rate_limited"};
        }
        *last_request = now;
    }
    std::optional<adc::LoginHub::BanTarget> selected;
    if (!live([&](adc::LoginHub& hub) { selected = hub.kick_target(verifier,spec.target); })) {
        throw HttpError{503,"unavailable"};
    }
    if (selected) {
        spec.details.target_kind = bans::kind_key(selected->kind);
        spec.details.target_subject = selected->subject;
    }
    auto operation = audit.begin_kick(actor.account.id,spec.target,bans::Directory::now(),spec.details);
    if (!operation.second && !identical(operation.first,spec)) { throw HttpError{409,"operation_conflict"}; }
    return operation;
}

std::pair<audit::KickEvent,bool> execute(database::Connection& connection, admin::VerifiedKickActor verifier, const LiveModerator& live,
    audit::KickEvent event) {
    const auto mode = event.details.operation_kind;
    std::string redirect;
    std::optional<database::Transaction> locked_redirect;
    if (mode == "redirect") {
        if (verifier.role != Role::owner) { throw HttpError{403,"forbidden"}; }
        const auto parts = std::string_view(event.details.operation_reference);
        const auto dot = parts.find('.');
        if (dot == parts.npos) { bad(); }
        locked_redirect.emplace(connection.transaction());
        const auto saved = connection.query(
            "SELECT address FROM dc24h_moderation_redirects WHERE id=? AND revision=? AND enabled=1 FOR UPDATE",
            {number(parts.substr(0,dot)),number(parts.substr(dot+1))}, {1,1,256,512});
        const auto address = saved.rows.empty() ? std::nullopt : saved.rows.front()[0];
        const auto url = address ? hublist::parse_url(*address,true) : std::nullopt;
        if (!url || !url->native()) { event.result = "redirect_stale"; }
        else { redirect = *address; }
    }
    if (event.result.empty()) {
        auto result = admin::KickError::unavailable;
        bool condition_failed = false;
        if (!live([&](adc::LoginHub& hub) {
                if (mode == "conditional") {
                    const auto watch = hub.observed_flood(verifier,event.target);
                    if (!watch || watch->refused < 3) { condition_failed = true; return; }
                }
                const auto account = mode == "technical" ? hub.authenticated_account(event.target) : std::nullopt;
                result = hub.kick_verified(verifier,event.target,event.details.reason,users::Clock::now(),redirect);
                if (result == admin::KickError::none && account) {
                    try { hub.expect_reconnect(event.id,*account,event.target); } catch (const std::bad_alloc&) {}
                }
            })) { throw HttpError{503,"outcome_unknown"}; }
        event.result = condition_failed ? std::string_view("condition") : admin::kick_result_key(result);
    }
    bool saved = false;
    try {
        if (locked_redirect) { locked_redirect->commit(); }
        audit::Repository(connection).finish_kick(event.id,verifier.account.value(),event.result,bans::Directory::now());
        saved = true;
    } catch (...) {}
    return {std::move(event),saved};
}

class DelayedKicks {
    struct Settlement {
        std::uint64_t id, actor;
        std::string result;
        bans::Timestamp at;
    };
    struct Job {
        audit::KickEvent event;
        std::string session;
        Clock::time_point due;
        bans::Timestamp due_at;
        Job(audit::KickEvent item, std::string_view digest) :
            event(std::move(item)), session(digest), due(Clock::now() + delayed_kick_wait),
            due_at(bans::Directory::now() + delayed_kick_wait.count()) {}
        Job(Job&&) noexcept = default;
        Job& operator=(Job&&) = delete;
        ~Job() { OPENSSL_cleanse(session.data(),session.size()); }
    };
public:
    DelayedKicks(database::Options options, LiveModerator live)
        : worker_([this,options=std::move(options),live=std::move(live)](std::stop_token stop) mutable {
            options.shutdown = stop;
            while (!stop.stop_requested()) {
                auto job = next(stop);
                if (stop.stop_requested()) { break; }
                settle_one(options);
                if (!job) {
                    // Pending work uses the steady clock. GCC 11's ThreadSanitizer
                    // misses the mutex release in the corresponding timed wait.
                    std::this_thread::sleep_for(std::chrono::milliseconds(200));
                    continue;
                }
                try {
                    std::optional<database::Connection> connection;
                    std::optional<admin::VerifiedKickActor> verifier;
                    std::string_view refusal = "unavailable";
                    try {
                        connection.emplace(options);
                        const auto actor = stage4_actor(*connection,job->session,stage4_now());
                        if (actor.account.id != job->event.actor) { throw HttpError{403,"forbidden"}; }
                        verifier = authorized(*connection,actor);
                    } catch (const HttpError& error) {
                        if (error.status == 401 || error.status == 403) { refusal = "stale"; }
                    } catch (const database::Error&) {}
                    if (!verifier) {
                        // Preflight failed before the reactor could change the session.
                        if (connection) { record_result(*connection, job->event.id, job->event.actor, refusal); }
                        else { remember(job->event.id, job->event.actor, refusal, bans::Directory::now()); }
                        continue;
                    }
                    const auto [event,saved] = execute(*connection,*verifier,live,std::move(job->event));
                    if (!saved) { remember(event); }
                } catch (...) {}
            }
        }) {}
    ~DelayedKicks() {
        worker_.request_stop();
        // Pair the shutdown notification with the mutex used by the wait predicate.
        std::lock_guard lock(mutex_);
        changed_.notify_one();
    }

    void remember(const audit::KickEvent& event) {
        remember(event.id, event.actor, event.result, bans::Directory::now());
    }
    void record_result(database::Connection& connection, std::uint64_t id, std::uint64_t actor, std::string_view result) {
        const auto at = bans::Directory::now();
        try {
            audit::Repository(connection).finish_kick(id, actor, result, at);
        } catch (...) {
            remember(id, actor, result, at);
            throw HttpError{503,"outcome_unknown"};
        }
    }
    std::optional<bans::Timestamp> put(audit::KickEvent event, std::string_view digest) {
        std::lock_guard lock(mutex_);
        if (queue_.size() == 16 || std::ranges::any_of(queue_,[&](const auto& job) {
            return job.second.event.actor == event.actor;
        })) { return {}; }
        const auto id = event.id;
        const auto queued = queue_.try_emplace(id, std::move(event), digest).first;
        changed_.notify_one();
        return queued->second.due_at;
    }
    bool cancel(std::uint64_t id, std::uint64_t actor) {
        std::lock_guard lock(mutex_);
        const auto found = queue_.find(id);
        if (found == queue_.end() || found->second.event.actor != actor) { return false; }
        queue_.erase(found);
        return true;
    }
    [[nodiscard]] std::optional<bans::Timestamp> due_at(std::uint64_t id) {
        std::lock_guard lock(mutex_);
        const auto queued = queue_.find(id);
        return queued == queue_.end() ? std::nullopt : std::optional{queued->second.due_at};
    }
private:
    void remember(std::uint64_t id, std::uint64_t actor, std::string_view result, bans::Timestamp at) {
        std::lock_guard lock(mutex_);
        if (settlements_.size() < 64) {
            settlements_.push_back({id, actor, std::string(result), at});
            changed_.notify_one();
        }
    }
    void settle_one(const database::Options& options) {
        std::optional<Settlement> pending;
        {
            std::lock_guard lock(mutex_);
            if (settlements_.empty() || retry_at_ > Clock::now()) { return; }
            pending = std::move(settlements_.front());
            settlements_.pop_front();
        }
        try {
            database::Connection connection(options);
            audit::Repository audit(connection);
            const auto prior = audit.kick(pending->id);
            if (prior && prior->actor == pending->actor && prior->outcome == "started") {
                audit.finish_kick(pending->id,pending->actor,pending->result,pending->at);
            }
        } catch (...) {
            std::lock_guard lock(mutex_);
            if (settlements_.size() < 64) { settlements_.push_back(std::move(*pending)); }
            retry_at_ = Clock::now()+std::chrono::seconds(1);
        }
    }
    std::optional<Job> next(std::stop_token stop) {
        std::unique_lock lock(mutex_);
        changed_.wait(lock, [&] {
            return stop.stop_requested() || !queue_.empty() || !settlements_.empty();
        });
        if (stop.stop_requested()) { return {}; }
        const auto now = Clock::now();
        const auto found = std::ranges::find_if(queue_,[&](const auto& job) { return job.second.due <= now; });
        if (found == queue_.end()) { return {}; }
        auto job = std::move(found->second);
        queue_.erase(found);
        return job;
    }
    std::mutex mutex_;
    std::condition_variable changed_;
    std::map<std::uint64_t,Job> queue_;
    std::deque<Settlement> settlements_;
    Clock::time_point retry_at_{};
    std::jthread worker_;
};

std::string batch_id(std::string_view group, std::uint64_t target) {
    const auto input = std::string(group) + ':' + std::to_string(target);
    std::array<unsigned char,32> bytes{};
    unsigned size{};
    if (EVP_Digest(input.data(),input.size(),bytes.data(),&size,EVP_sha256(),nullptr) != 1 || size != bytes.size()) {
        throw HttpError{503,"unavailable"};
    }
    std::string result;
    constexpr char hex[] = "0123456789abcdef";
    for (std::size_t i=0;i<16;++i) {
        if (i==4 || i==6 || i==8 || i==10) { result += '-'; }
        result += hex[bytes[i]>>4]; result += hex[bytes[i]&15];
    }
    return result;
}
std::string bind_batch(std::string_view group, const std::vector<std::uint64_t>& sessions) {
    std::string targets;
    for (const auto session : sessions) { targets += ":" + std::to_string(session); }
    return std::string(group) + ":" + batch_id(targets,sessions.size());
}

std::string do_moderation(const Fields& fields, database::Connection& connection, Stage4Actor actor, const LiveModerator& live,
    const std::string& instance, DelayedKicks& delays, const std::function<bool()>& degraded) {
    const auto operation = fields.get("operation");
    if (operation.starts_with("bans.")) { return live_bans(fields,connection,actor,live,instance,degraded()); }
    const auto verifier = authorized(connection,actor);
    if (operation == "kicks.cancel") {
        fields.exact({"operation","session_digest","id"});
        const auto id = number(fields.get("id"));
        if (delays.cancel(id, actor.account.id)) {
            delays.record_result(connection, id, actor.account.id, "canceled");
        } else {
            const auto prior = audit::Repository(connection).kick(id);
            if (!prior || prior->actor != actor.account.id || prior->details.operation_kind != "delayed" ||
                prior->result != "canceled") { throw HttpError{409,"stale"}; }
        }
        return response(200,R"({"changed":true})");
    }
    if (operation == "kicks.reconnect") {
        fields.exact({"operation","session_digest","id"});
        const auto event = audit::Repository(connection).kick(number(fields.get("id")));
        if (!event || event->details.operation_kind != "technical") { throw HttpError{404,"not_found"}; }
        if (event->actor != actor.account.id && !security::allows(actor.role,security::Permission::read_audit)) {
            throw HttpError{403,"forbidden"};
        }
        auto state = std::string_view{"interrupted"};
        if (event->details.instance == instance) {
            if (!live([&](adc::LoginHub& hub) { state = hub.reconnect_state(event->id); })) { throw HttpError{503,"unavailable"}; }
        }
        return response(200,Json{{"id",std::to_string(event->id)},{"state",state}}.dump());
    }
    if (fields.get("instance") != instance) { throw HttpError{409,"stale_session"}; }
    if (operation == "kicks.batch") {
        fields.exact({"operation","session_digest","instance","targets","reason","confirm","operation_id","category","staff_note"});
        auto targets = fields.get("targets");
        std::vector<std::uint64_t> sessions;
        while (!targets.empty()) {
            const auto divider = targets.find(',');
            const auto id = number(targets.substr(0,divider));
            if (sessions.size() == 5 || std::ranges::find(sessions,id) != sessions.end()) { bad(); }
            sessions.push_back(id);
            if (divider == targets.npos) { break; }
            targets.remove_prefix(divider+1);
            if (targets.empty()) { bad(); }
        }
        const auto group = fields.get("operation_id");
        if (sessions.empty() || !admin::moderation_operation_id(group)) { bad(); }
        const auto binding = bind_batch(group,sessions);
        if (const auto prior = audit::Repository(connection).batch_binding(actor.account.id,group); prior && *prior != binding) {
            throw HttpError{409,"operation_conflict"};
        }
        auto rows = Json::array();
        for (const auto session : sessions) {
            try {
                const auto fresh = stage4_actor(connection,fields.get("session_digest"),stage4_now());
                auto spec = specification(fields,session,batch_id(group,session),true,"batch",binding);
                auto [event,created] = prepare(connection,fresh,std::move(spec),instance,live);
                bool saved = !created;
                if (created) { std::tie(event,saved) = execute(connection,authorized(connection,fresh),live,std::move(event)); }
                if (!saved) { delays.remember(event); }
                rows.push_back({{"session",std::to_string(session)},{"id",std::to_string(event.id)},
                    {"result",event.result.empty() ? "unconfirmed" : event.result},{"audit_saved",saved}});
            } catch (const HttpError& error) {
                rows.push_back({{"session",std::to_string(session)},{"id",nullptr},{"result",error.key},{"audit_saved",false}});
            } catch (...) {
                rows.push_back({{"session",std::to_string(session)},{"id",nullptr},{"result","unconfirmed"},{"audit_saved",false}});
            }
        }
        return response(200,Json{{"results",std::move(rows)}}.dump());
    }
    const auto target = number(fields.get("target_session"));
    if (operation == "kicks.warn" || operation == "kicks.watch") {
        fields.exact({"operation","session_digest","instance","target_session","reason"});
        const auto reason = fields.get("reason");
        admin::KickError result{admin::KickError::unavailable};
        if (!live([&](adc::LoginHub& hub) {
                result = operation == "kicks.warn" ? hub.warn_verified(verifier,target,reason) : hub.observe_flood(verifier,target,reason);
            })) { throw HttpError{503,"unavailable"}; }
        if (result != admin::KickError::none) { reject_kick(admin::kick_result_key(result)); }
        return response(200,Json{{"queued_at",bans::Directory::now()}}.dump());
    }
    if (operation == "kicks.watch.status") {
        fields.exact({"operation","session_digest","instance","target_session"});
        std::optional<adc::LoginHub::FloodObservation> report;
        if (!live([&](adc::LoginHub& hub) { report = hub.observed_flood(verifier,target); })) { throw HttpError{503,"unavailable"}; }
        if (!report) { throw HttpError{409,"stale_session"}; }
        return response(200,Json{{"refused",report->refused},{"ends_at",report->ends_at}}.dump());
    }
    if (operation != "kicks.delay" && operation != "kicks.technical" && operation != "kicks.conditional" &&
        operation != "kicks.redirect") { throw HttpError{404,"not_found"}; }
    const bool redirect = operation == "kicks.redirect";
    if (redirect) {
        if (actor.role != Role::owner) { throw HttpError{403,"forbidden"}; }
        fields.exact({"operation","session_digest","instance","target_session","reason","confirm","operation_id",
            "category","staff_note","redirect_id","revision"});
    } else {
        fields.exact({"operation","session_digest","instance","target_session","reason","confirm","operation_id","category","staff_note"});
    }
    const auto reference = redirect ? std::to_string(number(fields.get("redirect_id"))) + '.' +
        std::to_string(number(fields.get("revision"))) : std::string{};
    const auto mode = operation == "kicks.delay" ? "delayed" : std::string(operation.substr(6));
    auto spec = specification(fields,target,std::string(fields.get("operation_id")),true,mode,reference);
    auto [event,created] = prepare(connection,actor,std::move(spec),instance,live);
    if (operation == "kicks.delay") {
        if (event.result == "closing") { reject_kick("already_closing"); }
        if (!event.result.empty()) { reject_kick(event.result); }
        const auto due_at = created ? delays.put(event, fields.get("session_digest")) : delays.due_at(event.id);
        if (created && !due_at) {
            delays.record_result(connection, event.id, actor.account.id, "rate_limited");
            reject_kick("rate_limited");
        }
        if (!due_at) { throw HttpError{503,"outcome_unknown"}; }
        return response(200, Json{{"id", std::to_string(event.id)}, {"due_at", *due_at}}.dump());
    }
    if (!created) { return kick_result(event,true); }
    auto [result,saved] = execute(connection,authorized(connection,actor),live,std::move(event));
    if (!saved) { delays.remember(result); }
    return kick_result(result,saved);
}
} // namespace

AccountHandler stage4_kick_handler(database::Options options, std::string instance, LiveModerator live,
    std::function<bool()> degraded) {
    auto delays = std::make_shared<DelayedKicks>(options,live);
    return [options=std::move(options),instance=std::move(instance),live=std::move(live),degraded=std::move(degraded),
            delays=std::move(delays),last=Clock::time_point{}](const Request& request) mutable {
        try {
            if (request.method != "POST") { throw HttpError{405,"method_not_allowed"}; }
            Fields fields;
            form(request.body,fields,13);
            database::Connection connection(options);
            const auto actor = stage4_actor(connection,fields.get("session_digest"),stage4_now());
            if (fields.values.contains("operation")) { return do_moderation(fields,connection,actor,live,instance,*delays,degraded); }
            const bool detailed = fields.values.contains("operation_id");
            if (detailed && fields.values.contains("rule_reference")) {
                fields.exact({"session_digest","target_session","instance","reason","confirm","operation_id","category","staff_note","rule_reference"});
            } else if (detailed) {
                fields.exact({"session_digest","target_session","instance","reason","confirm","operation_id","category","staff_note"});
            } else { fields.exact({"session_digest","target_session","instance","reason","confirm"}); }
            const auto operation = detailed ? fields.get("operation_id") : std::string_view{};
            const auto target = number(fields.get("target_session"));
            const auto spec = specification(fields,target,std::string(operation),detailed,"standard");
            if (detailed) {
                (void)authorized(connection,actor);
                if (const auto prior = audit::Repository(connection).kick_operation(actor.account.id,operation)) {
                    if (!identical(*prior,spec)) { throw HttpError{409,"operation_conflict"}; }
                    return kick_result(*prior,true);
                }
            }
            auto [event,created] = prepare(connection,actor,spec,instance,live,&last);
            if (!created) { return kick_result(event,true); }
            auto [result,saved] = execute(connection,authorized(connection,actor),live,std::move(event));
            if (!saved) { delays->remember(result); }
            return kick_result(result,saved);
        } catch (const HttpError& error) {
            return response(error.status,"{\"error\":" + json_string(error.key) + "}");
        } catch (const database::Error& error) {
            if (error.outcome_unknown()) { return response(503,R"({"error":"outcome_unknown"})"); }
        } catch (...) {}
        return response(503,R"({"error":"unavailable"})");
    };
}

} // namespace dc24h::api
