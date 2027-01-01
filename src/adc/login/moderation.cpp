#include "output.hpp"
#include "dc24h/admin/moderation_reason.hpp"

namespace dc24h::adc {
using namespace login_detail;
using admin::HubCommand;
using logging::JsonCategory;

namespace {
std::optional<std::uint64_t> moderation_number(std::string_view text) noexcept {
    std::uint64_t value{};
    if(text.empty()||text.front()=='0'){return {};}
    const auto [end,error]=std::from_chars(text.data(),text.data()+text.size(),value);
    if(error!=std::errc{}||end!=text.data()+text.size()||value==0||value>std::uint64_t(std::numeric_limits<std::int64_t>::max())){return {};}
    return value;
}

constexpr std::array<std::string_view, 7> kick_outcomes{
    "applied", "forbidden", "unavailable", "invalid_time", "invalid_reason", "resources", "already_closing"};
constexpr std::array<std::string_view, 6> mute_outcomes{
    "applied", "forbidden", "unavailable", "invalid_time", "invalid_scope", "resources"};

} // namespace

bool LoginHub::ip_banned(std::string_view numeric_peer, bans::Timestamp now) const noexcept {
    return limits_.bans && limits_.bans->ip(numeric_peer, now).has_value();
}
bool LoginHub::admission_ip_banned(std::string_view numeric_peer, bool secure) const noexcept {
    if (!limits_.bans) { return false; }
    const auto key = security::AuthenticationAddress::parse(numeric_peer);
    const auto now = bans::Directory::now();
    return key && limits_.bans->ip(*key,now) && (!secure || !limits_.bans->maybe_excepted(*key,now));
}
bool LoginHub::feature_restricted(const Peer& peer, bans::Feature feature) const noexcept {
    const auto auth = peer.lifecycle.authentication();
    return auth && limits_.bans && limits_.bans->restricted(auth->account_id.value(), feature, bans::Directory::now());
}

std::optional<bans::Decision> LoginHub::session_ban(const bans::Directory& policy, const Peer& peer,
    bans::Timestamp at) noexcept {
    const auto auth = peer.lifecycle.authentication();
    std::optional<std::uint64_t> ip_account;
    const bool secure = peer.lifecycle.transport() == users::Transport::adcs;
    if (secure && auth) { ip_account = auth->account_id.value(); }
    else if (secure && peer.verified_account) { ip_account = peer.verified_account->value(); }
    const bool pending = secure && !peer.lifecycle.ready() && !ip_account && policy.maybe_excepted(peer.peer_address,at);
    auto decision = pending ? std::nullopt : policy.ip_for_account(peer.peer_address,ip_account,at);
    const auto merge = [&](const std::optional<bans::Decision>& candidate) {
        if (candidate && (!decision || (decision->expires_at &&
            (!candidate->expires_at || *candidate->expires_at > *decision->expires_at)))) { decision = candidate; }
    };
    if (peer.session.info()) {
        if (const auto cid = peer.session.info()->field("ID")) { merge(policy.cid(*cid, at)); }
    }
    if (auth) { merge(policy.account(auth->account_id.value(), at)); }
    else if (peer.pending_account) { merge(policy.account(*peer.pending_account, at)); }
    else if (peer.verified_account) { merge(policy.account(peer.verified_account->value(), at)); }
    return decision;
}

LoginHub::BanImpact LoginHub::ban_impact(const bans::Directory& proposal) const noexcept {
    constexpr std::size_t sample_limit = 64;
    BanImpact impact;
    impact.observed_at = bans::Directory::now();
    std::size_t inspected{};
    for (const auto& [id, peer] : peers_) {
        (void)id;
        if (++inspected > sample_limit) { impact.truncated = true; break; }
        if (peer->lifecycle.closing() || peer->lifecycle.immediate()) { continue; }
        ++impact.sampled;
        if (!session_ban(proposal, *peer, impact.observed_at)) { continue; }
        if (peer->lifecycle.ready()) { ++impact.ready; }
        else { ++impact.logging_in; }
        const auto auth = peer->lifecycle.authentication();
        if (auth && security::outranks(auth->role, accounts::Role::vip)) { ++impact.staff; }
    }
    return impact;
}

std::optional<LoginHub::BanTarget> LoginHub::ban_target(admin::VerifiedKickActor actor, Id target) const {
    const auto found = peers_.find(target);
    if (found == peers_.end() || !found->second->lifecycle.ready()) { return {}; }
    const auto& peer = *found->second;
    const auto auth = peer.lifecycle.authentication();
    const auto role = auth ? auth->role : accounts::Role::guest;
    const auto operation = auth ? security::ModerationOperation::ban_account : security::ModerationOperation::ban_cid;
    security::ModerationTarget view;
    view.subject = auth ? security::ModerationSubject::account : security::ModerationSubject::cid;
    view.role = role;
    view.account_bound = auth.has_value();
    view.same_actor = auth && auth->account_id == actor.account;
    if (security::moderate(operation, {actor.role}, view, limits_.roles).refusal != security::ModerationRefusal::none) { return {}; }
    return moderation_identity(target);
}
std::optional<LoginHub::BanTarget> LoginHub::moderation_identity(Id target) const {
    const auto found = peers_.find(target);
    if (found == peers_.end() || !found->second->lifecycle.ready()) { return {}; }
    const auto& peer = *found->second;
    if (const auto auth = peer.lifecycle.authentication()) {
        return BanTarget{bans::Kind::account, std::to_string(auth->account_id.value()), auth->role};
    }
    if (peer.session.info()) {
        if (const auto cid = peer.session.info()->field("ID")) { return BanTarget{bans::Kind::cid, std::string(*cid), accounts::Role::guest}; }
    }
    return {};
}
std::optional<LoginHub::BanTarget> LoginHub::kick_target(admin::VerifiedKickActor actor, Id target) const {
    const auto key = users::SessionId::from_value(target);
    return key && kick_core_.check_verified(actor, *key) == admin::KickError::none ? moderation_identity(target) : std::nullopt;
}

void LoginHub::expect_reconnect(std::uint64_t event, std::uint64_t account, Id previous) {
    if (reconnects_.size() == 32) { reconnects_.erase(reconnects_.begin()); }
    reconnects_.emplace(event, ReconnectWatch{account, previous, users::Clock::now() + std::chrono::seconds(90), false});
}
std::string_view LoginHub::reconnect_state(std::uint64_t event) const noexcept {
    const auto watch = reconnects_.find(event);
    if (watch == reconnects_.end()) { return "unobserved"; }
    if (watch->second.returned) { return "returned"; }
    return users::Clock::now() < watch->second.deadline ? "waiting" : "unconfirmed";
}

bool LoginHub::start_ban_watch(std::uint64_t actor, std::string token, const std::string& subject) {
    const auto now = users::Clock::now();
    if (address_watches_.size() >= 8) {
        std::erase_if(address_watches_, [&](const auto& entry) {
            return entry.second.report.partial || entry.second.deadline <= now;
        });
    }
    if (address_watches_.size() >= 8 || std::ranges::any_of(address_watches_, [&](const auto& entry) {
            return entry.second.actor == actor && entry.second.deadline > now && !entry.second.report.partial;
        })) { return false; }
    const auto at = bans::Directory::now();
    const auto revision = limits_.bans ? limits_.bans->policy_revision() : 0;
    return address_watches_.emplace(std::move(token), AddressWatch{actor,
        bans::Directory({{bans::Kind::ip,subject,{}}}), now + std::chrono::minutes(10),
        BanWatchReport{0,0,0,revision,revision,at,at+600}}).second;
}
std::optional<LoginHub::BanWatchReport> LoginHub::ban_watch(std::uint64_t actor, const std::string& token) const {
    const auto found = address_watches_.find(token);
    if (found == address_watches_.end() || found->second.actor != actor) { return {}; }
    auto report = found->second.report;
    report.finished = report.partial || found->second.deadline <= users::Clock::now();
    return report;
}
void LoginHub::observe_ip_admission(std::string_view address, bool refused) noexcept {
    if (address_watches_.empty()) { return; }
    const auto at = bans::Directory::now();
    const auto now = users::Clock::now();
    for (auto& [token,watch] : address_watches_) {
        (void)token;
        if (watch.deadline <= now || watch.report.partial || !watch.policy.ip(address,at)) { continue; }
        ++watch.report.attempts;
        if (refused) { ++watch.report.refused; }
        watch.report.latest_revision = limits_.bans ? limits_.bans->policy_revision() : 0;
        if (watch.report.attempts >= 4096) { watch.report.partial = true; watch.report.ends_at = at; }
    }
}
void LoginHub::observe_moderation_login(const Peer& peer) noexcept {
    const auto now = users::Clock::now();
    if (const auto auth = peer.lifecycle.authentication()) {
        for (auto& [event,watch] : reconnects_) {
            (void)event;
            if (watch.deadline > now && watch.previous < peer.lifecycle.id().value() && watch.account == auth->account_id.value()) {
                watch.returned = true;
            }
        }
    }
    if (address_watches_.empty()) { return; }
    const auto at = bans::Directory::now();
    for (auto& [token,watch] : address_watches_) {
        (void)token;
        if (watch.deadline > now && !watch.report.partial && watch.policy.ip(peer.peer_address,at)) { ++watch.report.ready; }
    }
}

LoginHub::BanObservation LoginHub::ban_observation() noexcept {
    kick_increment(ban_observations_);
    return {limits_.bans, ban_observations_, ban_applied_at_, bans::Directory::now()};
}
std::optional<bans::Timestamp> LoginHub::previous_ban_observation(std::uint64_t id, std::uint64_t revision) const noexcept {
    std::optional<bans::Timestamp> last;
    for (const auto& observed : previous_bans_) {
        if (observed.directory && observed.directory->contains(id,revision,observed.applied_at) &&
            (!last || *last < observed.applied_at)) { last = observed.applied_at; }
    }
    return last;
}

std::size_t LoginHub::replace_bans(std::shared_ptr<const bans::Directory> policy) {
    if(!policy){throw std::invalid_argument("Missing ban snapshot");}
    const bool enforce = !limits_.bans || !limits_.bans->same_enforcement(*policy);
    if (limits_.bans && policy->policy_revision() < limits_.bans->policy_revision()) { previous_bans_.fill({}); }
    else if (limits_.bans && policy->policy_revision() != limits_.bans->policy_revision()) {
        previous_bans_[next_previous_bans_] = {limits_.bans,0,ban_applied_at_,0};
        next_previous_bans_ = (next_previous_bans_ + 1) % previous_bans_.size();
    }
    limits_.bans=std::move(policy);
    const auto at = ban_applied_at_ = bans::Directory::now();
    if (!enforce) { return 0; }
    ip_exceptions_checked_at_ = at;
    return enforce_bans(at);
}

std::size_t LoginHub::expire_ip_exceptions(std::optional<bans::Timestamp> observed_at) {
    if (!limits_.bans || !limits_.bans->has_ip_exceptions()) { return 0; }
    const auto at = observed_at ? *observed_at : bans::Directory::now();
    const auto previous = std::exchange(ip_exceptions_checked_at_, at);
    if (at <= previous || !limits_.bans->ip_exception_expired_since(previous, at)) { return 0; }

    const auto closed = enforce_bans(at);
    if (logger_ && closed != 0) {
        logger_->event_json(JsonCategory::admin, "ban_ip_exception_expired", {{"connections_closed", closed}});
    }
    return closed;
}

std::size_t LoginHub::enforce_bans(bans::Timestamp at) {
    std::size_t closed{};
    for(auto& [id,owned]:peers_){
        auto& peer=*owned;
        if(peer.lifecycle.closing()||peer.lifecycle.immediate()){continue;}
        const auto decision = session_ban(*limits_.bans, peer, at);
        if(!decision){continue;}
        if (peer.lifecycle.ready()) {
            const auto auth = peer.lifecycle.authentication();
            peer.moderation_close_target = security::ModerationTarget{
                security::ModerationSubject::session, auth ? auth->role : accounts::Role::guest};
            peer.moderated_account = auth ? std::optional{auth->account_id} : std::nullopt;
        }
        ++closed;
        const auto now=users::Clock::now();
        (void)search_.forget_searches(peer.lifecycle.id());
        if(peer.lifecycle.phase()==users::Phase::accepted){
            check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::banned,now));
            continue;
        }
        try {
            const auto left=decision->expires_at?std::max<std::int64_t>(1,*decision->expires_at-at):-1;
            reject(peer,decision->expires_at?"232":"231",{},"Access blocked",users::CloseCause::banned,now,left);
        }catch(const std::bad_alloc&){
            check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::banned,now));
        }
    }
    return closed;
}

admin::KickError LoginHub::kick(Id actor,Id target,std::string_view reason,users::TimePoint now) {
    const auto result = kick_impl(actor, {}, target, reason, now);
    if (logger_) {
        logger_->event_json(JsonCategory::admin, "kick", {
            {"actor_connection_id", actor}, {"target_connection_id", target},
            {"outcome", kick_outcomes[static_cast<std::size_t>(result)]},
        });
    }
    return result;
}
admin::KickError LoginHub::kick_verified(admin::VerifiedKickActor actor,Id target,std::string_view reason,users::TimePoint now,
    std::string_view redirect) {
    const auto result = kick_impl({}, actor, target, reason, now, redirect);
    if (logger_) {
        logger_->event_json(JsonCategory::admin, "kick", {
            {"actor_account_id", actor.account.value()}, {"target_connection_id", target},
            {"outcome", kick_outcomes[static_cast<std::size_t>(result)]},
        });
    }
    return result;
}
bool LoginHub::kick_duty_allows(std::uint64_t account, std::string_view channel) const noexcept {
    return !limits_.bans || limits_.bans->duty_allows(account, channel, {}, {}, bans::Directory::now());
}

admin::KickError LoginHub::kick_impl(std::optional<Id> actor,std::optional<admin::VerifiedKickActor> verified,
                                    Id target,std::string_view reason,users::TimePoint now,std::string_view redirect) {
    using admin::KickError;auto& stats=kick_statistics_.values;kick_increment(stats[0]);
    const auto source=actor?users::SessionId::from_value(*actor):std::nullopt;
    const auto destination=users::SessionId::from_value(target);
    const auto denied=[&](KickError error){kick_increment(stats[2]);return error;};
    if((!source&&!verified)||!destination){return denied(KickError::unavailable);}
    if (verified) {
        const auto found = peers_.find(target);
        if (found != peers_.end() && found->second->lifecycle.closing() && found->second->moderation_close_target) {
            auto view = *found->second->moderation_close_target;
            view.same_actor = found->second->moderated_account == verified->account;
            return denied(security::moderate(security::ModerationOperation::kick, {verified->role}, view, limits_.roles).refusal
                == security::ModerationRefusal::none ? KickError::already_closing : KickError::forbidden);
        }
    }
    const auto permission=verified?kick_core_.check_verified(*verified,*destination):kick_core_.check(*source,*destination,now);
    if(permission!=KickError::none){return denied(permission);}
    const auto acting = verified ? std::optional{verified->account.value()} : authenticated_account(*actor);
    if (acting && !kick_duty_allows(*acting, verified ? "webadmin" : "adc")) {
        return denied(KickError::forbidden);
    }
    bool committed=false;
    try {
        if(reason.size()>admin::max_kick_reason_bytes||!text::valid_public_text(reason)){return denied(KickError::invalid_reason);}
        if(reason.empty()){reason=limits_.hub_profile.message("Kicked from hub");}
        auto& peer=*peers_.at(target);
        const auto* actor_identity=actor?session_model(*actor).identity():nullptr;
        const auto* target_identity=peer.lifecycle.identity();
        if((actor&&!actor_identity)||!target_identity){return denied(KickError::unavailable);}
        const auto actor_sid=actor?Sid::parse(actor_identity->sid()):std::nullopt;
        const auto target_sid=Sid::parse(target_identity->sid());
        if((actor&&!actor_sid)||!target_sid){return denied(KickError::unavailable);}
        auto status=make_status(*StatusCode::parse("230"),reason);
        QuitOptions options;options.initiator=actor_sid;options.message=reason;options.reconnect_after=0;options.redirect=redirect;
        auto quit=make_quit(*target_sid,options);
        const auto auth = peer.lifecycle.authentication();
        if(sessions_.begin_close(*destination,users::CloseCause::kicked,now)){return denied(KickError::invalid_time);}
        peer.moderation_close_target = security::ModerationTarget{
            security::ModerationSubject::session, auth ? auth->role : accounts::Role::guest};
        peer.moderated_account = auth ? std::optional{auth->account_id} : std::nullopt;
        committed=true;kick_increment(stats[1]);
        (void)search_.forget_searches(*destination);
        // Preserve the TLS-pinned/partially-sent front, cancel later traffic.
        // The terminal IQUI is the final frame; normal routing now denies target.
        discard_output(peer, true);
        if (!enqueue(peer, std::move(status), Completion::observe, OutputPolicy::required) ||
            !enqueue(peer, std::move(quit), Completion::observe, OutputPolicy::required)) { kick_increment(stats[4]); }
        else{peer.quit_queued=true;}
        return KickError::none;
    }catch(const std::bad_alloc&){
        if(committed){
            kick_increment(stats[4]);
            (void)sessions_.force_close(*destination,users::CloseCause::internal_error,now);
            return KickError::none;
        }
        kick_increment(stats[3]);return KickError::resources;
    }
}
void LoginHub::poll_moderation() {
    poll_scheduled_kicks();
    if(!limits_.moderation){return;}
    using admin::LiveState;using admin::LiveAction;
    for(const auto& job:limits_.moderation->snapshot()){
        if(!job){continue;}
        const auto state=job->state.load();
        if(state==LiveState::prepared){
            // Only the reactor can make the kick effective. Re-resolve the
            // original actor and target lifetimes after the durable intent.
            const auto actor=authenticated_session(job->actor_session);
            if (actor && actor->account_id.value() == job->actor_account && actor->role == job->actor_role) {
                const auto found = peers_.find(job->target);
                job->kick_result = found != peers_.end() && found->second->lifecycle.closing()
                    ? kick_verified({actor->account_id, actor->role}, job->target, job->reason)
                    : kick(job->actor_session, job->target, job->reason);
                job->succeeded = job->kick_result == admin::KickError::none;
            }
            job->state.store(LiveState::finish);
        }else if(state==LiveState::complete||state==LiveState::failed){
            const auto actor=authenticated_session(job->actor_session);
            if(actor&&actor->account_id.value()==job->actor_account){
                auto& peer=*peers_.at(job->actor_session);
                try {
                    const bool success=state==LiveState::complete&&job->succeeded;
                    if (job->action == LiveAction::banlist) {
                        if (actor->role == job->actor_role) {
                            // Drain each wire chunk before queuing more of the page.
                            if (!peer.output.empty()) { continue; }
                            const auto reply = success ? std::string_view(job->reply) : "Ban list unavailable";
                            job->ban_reply_offset += reply_to_command_chunk(peer, reply.substr(job->ban_reply_offset));
                            if (job->ban_reply_offset < reply.size()) { continue; }
                            if (success && job->ban_cursor != 0) {
                                job->ban_reply_offset = 0;
                                job->state.store(LiveState::queued);
                                continue;
                            }
                        }
                    } else if (job->action == LiveAction::kick_status || job->action == LiveAction::ban_status) {
                        if (actor->role == job->actor_role) {
                            std::string reply = success ? job->reply :
                                "Moderation record unavailable: " + std::to_string(job->target);
                            if (success && job->action == LiveAction::ban_status) {
                                const auto observation = ban_observation();
                                if (observation.directory) {
                                    reply += " | policy " + std::to_string(observation.directory->policy_revision());
                                    if (observation.directory->contains(job->target, job->record_revision, observation.observed_at)) {
                                        reply += " | active in hub";
                                    } else if (observation.directory->policy_revision() < job->policy_revision) {
                                        reply += " | awaiting refresh";
                                    } else { reply += " | inactive"; }
                                }
                            }
                            (void)reply_to_command(peer, reply);
                        }
                    } else {
                        std::string description;
                        if(state==LiveState::failed){description="Moderation not confirmed; inspect audit before retrying";}
                        else if (!success && !job->refusal.empty()) { description = job->refusal; }
                        else if(!success){description=job->action == LiveAction::kick && job->record_id ?
                            std::string(admin::kick_result_key(job->kick_result)) + "; kick ID " + std::to_string(job->record_id)
                            : "Moderation refused";}
                        else if(job->action==LiveAction::kick){description="User kicked; audit saved; ID " + std::to_string(job->record_id);}
                        else if(job->action==LiveAction::ban){description="Ban saved; ID "+std::to_string(job->record_id);}
                        else{description="Ban revoked; ID "+std::to_string(job->record_id);}
                        (void)enqueue(peer,localized_status(*StatusCode::parse(success?"000":"100"),description,"BMSG"));
                    }
                }catch(const std::bad_alloc&){(void)sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now());}
            }
            if (logger_) {
                constexpr std::array<std::string_view, 6> action_names{"ban", "unban", "kick", "banlist", "kick_status", "ban_status"};
                const auto outcome = state == LiveState::failed ? "unconfirmed" : (job->succeeded ? "completed" : "refused");
                logger_->event_json(JsonCategory::admin, "moderation_result", {
                    {"action", action_names[static_cast<std::size_t>(job->action)]}, {"outcome", outcome},
                    {"actor_connection_id", job->actor_session}, {"actor_account_id", job->actor_account},
                    {"record_id", job->record_id},
                });
            }
            limits_.moderation->release(job);
        }
    }
}
void LoginHub::route_ban(Id id,const Message& message,users::TimePoint now) {
    auto& sender=*peers_.at(id);
    try {
        const auto notify=[&](std::string_view code,std::string_view description){
            (void)enqueue(sender,localized_status(*StatusCode::parse(code),description,"BMSG"));
        };
        std::string_view input=message.parameters.front();
        const auto command=take_word(input);
        using security::ModerationOperation;
        const auto operation=command=="+unban"?ModerationOperation::revoke_ban:ModerationOperation::ban_cid;
        const auto actor=authenticated_session(id);
        if(!actor||!security::actor_may(operation,actor->role,limits_.roles)){
            notify("125","Ban denied");return;
        }
        if(!limits_.moderation){notify("100","Moderation storage unavailable");return;}
        if(message.parameters.size()!=1){notify("100","Invalid ban command");return;}
        const auto subject=take_word(input);
        auto job=std::make_shared<admin::LiveJob>();
        job->actor_session=id;job->actor_account=actor->account_id.value();job->actor_role=actor->role;
        if(command=="+unban"){
            const auto ban_id=moderation_number(subject);
            if(!ban_id||!input.empty()){notify("100","Use +unban <ban-id>");return;}
            job->action=admin::LiveAction::unban;job->target=*ban_id;
        }else{
            if(subject.empty()){notify("100","Use +ban <nick|account:id|cid:CID|ip:address> [reason]");return;}
            const bool cooldown = command == "+kickpause";
            if(command=="+tempban" || cooldown){
                const auto duration=moderation_number(take_word(input));
                if(!duration||*duration>bans::max_duration_seconds){notify("100","Use +tempban <target> <seconds> [reason]");return;}
                job->duration=*duration;
                if (cooldown && ((*duration != 120 && *duration != 300 && *duration != 900) ||
                    subject.starts_with("account:") || subject.starts_with("cid:") || subject.starts_with("ip:"))) {
                    notify("100","Use +kickpause <nickname> <120|300|900> [reason]"); return;
                }
            }
            if(input.empty()){input=cooldown ? "A short break from hub access." : "Banned from hub";}
            if(input.size()>256||!text::valid_public_text(input)){notify("100","Invalid ban reason");return;}
            job->reason=input;job->action=admin::LiveAction::ban;
            if(subject.starts_with("account:")){job->kind=bans::Kind::account;job->subject=subject.substr(8);}
            else if(subject.starts_with("cid:")){job->kind=bans::Kind::cid;job->subject=subject.substr(4);}
            else if(subject.starts_with("ip:")){job->kind=bans::Kind::ip;job->subject=subject.substr(3);}
            else {
                const auto* target=sessions_.by_nickname(subject);
                if(!target||!target->ready()||now<actor->established_at){
                    notify("125","Target unavailable or ban denied");return;
                }
                const auto auth=target->authentication();
                security::ModerationTarget view;
                view.subject=auth?security::ModerationSubject::account:security::ModerationSubject::cid;
                view.role=auth?auth->role:accounts::Role::guest;
                view.same_actor=auth&&auth->account_id==actor->account_id;
                view.account_bound=auth.has_value();
                const auto ban=auth?ModerationOperation::ban_account:ModerationOperation::ban_cid;
                if(security::moderate(ban,{actor->role},view,limits_.roles).refusal!=security::ModerationRefusal::none){
                    notify("125","Target unavailable or ban denied");return;
                }
                if(auth){
                    job->kind=bans::Kind::account;job->subject=std::to_string(auth->account_id.value());
                }else {
                    const auto& peer=*peers_.at(target->id().value());
                    const auto cid=peer.session.info()?peer.session.info()->field("ID"):std::nullopt;
                    if(!cid){notify("100","Target identity unavailable");return;}
                    job->kind=bans::Kind::cid;job->subject=*cid;
                }
            }
            const auto canonical=bans::canonical_subject(job->kind,job->subject);
            if(!canonical){notify("100","Invalid ban target");return;}
            job->subject=*canonical;
        }
        if(!limits_.moderation->submit(std::move(job))){notify("100","Moderation busy");return;}
        notify("000","Moderation queued; awaiting database confirmation");
    }catch(const std::bad_alloc&){(void)sessions_.force_close(sender.lifecycle.id(),users::CloseCause::internal_error,now);}
}
void LoginHub::route_kick(Id id,const Message& message,users::TimePoint now) {
    // Only a plain public chat command is consumed; private messages never turn
    // into administrative commands. State/source and shared flood checks ran first.
    auto command=std::string_view(message.parameters[0]);
    admin::KickError result=admin::KickError::invalid_reason;
    if(message.parameters.size()==1&&command.size()>6){
        command.remove_prefix(6);const auto space=command.find(' ');const auto name=command.substr(0,space);
        const auto* target=sessions_.by_nickname(name);
        auto reason=space==std::string_view::npos?std::string_view{}:command.substr(space+1);
        auto category = std::string_view{"other"};
        if (reason.starts_with('@')) {
            auto remainder = reason;
            if (const auto* preset = admin::moderation_reason(take_word(remainder).substr(1))) {
                category = preset->code;
                reason = remainder.empty() ? (limits_.hub_profile.language_code() == "pl" ? preset->polish : preset->english) : remainder;
            }
        }
        if(limits_.moderation&&target&&kick_core_.check(peers_.at(id)->lifecycle.id(),target->id(),now)==admin::KickError::none&&
            reason.size()<=admin::max_kick_reason_bytes&&text::valid_public_text(reason)){
            try{
                const auto actor=authenticated_session(id);
                if(actor){
                    const bool queued=queue_kick(*actor, target->id().value(), reason, category);
                    (void)enqueue(*peers_.at(id),localized_status(*StatusCode::parse(queued?"000":"100"),
                        queued?"Kick queued; awaiting audit":"Moderation busy","BMSG"));
                    return;
                }
            }catch(const std::bad_alloc&){(void)sessions_.force_close(peers_.at(id)->lifecycle.id(),users::CloseCause::internal_error,now);return;}
        }
        // No database: preserve the existing in-memory kick. With a database
        // an eligible kick must go through the durable intent path.
        if(limits_.moderation&&target&&kick_core_.check(peers_.at(id)->lifecycle.id(),target->id(),now)==admin::KickError::none&&
            reason.size()<=admin::max_kick_reason_bytes&&text::valid_public_text(reason)){
            result=admin::KickError::resources;
        }else{result=kick(id,target?target->id().value():0,reason,now);}
    }else{kick_increment(kick_statistics_.values[0]);kick_increment(kick_statistics_.values[2]);}
    auto& sender=*peers_.at(id);
    try {
        const auto code=result==admin::KickError::none?"000":result==admin::KickError::forbidden?"125":"100";
        const auto description=result==admin::KickError::none?"User kicked":result==admin::KickError::forbidden?"Kick denied":"Kick refused; use +kick <nickname> [reason]";
        (void)enqueue(sender,localized_status(*StatusCode::parse(code),description,"BMSG"));
    }catch(const std::bad_alloc&){(void)sessions_.force_close(sender.lifecycle.id(),users::CloseCause::internal_error,now);}
}
std::optional<users::ChatMute> LoginHub::chat_mute(Id id) const noexcept {
    const auto session=users::SessionId::from_value(id);const auto* model=session?sessions_.find(*session):nullptr;
    return model&&model->ready()?std::optional<users::ChatMute>{model->chat_mute()}:std::nullopt;
}
admin::MuteError LoginHub::mute(Id actor,Id target,admin::MuteScope scope,bool enabled,users::TimePoint now) {
    return mute(actor, target, scope, enabled, now, nullptr);
}
admin::MuteError LoginHub::mute(Id actor, Id target, admin::MuteScope scope, bool enabled, users::TimePoint now, Peer* reply_to) {
    const auto result = mute_impl(actor, target, scope, enabled, now, reply_to);
    if (logger_) {
        logger_->event_json(JsonCategory::admin, enabled ? "mute" : "unmute", {
            {"actor_connection_id", actor}, {"target_connection_id", target}, {"scope", admin::mute_scope_key(scope)},
            {"outcome", mute_outcomes[static_cast<std::size_t>(result)]},
        });
    }
    return result;
}
admin::MuteError LoginHub::mute_impl(Id actor, Id target, admin::MuteScope scope, bool enabled, users::TimePoint now,
                                    Peer* reply_to) {
    using admin::MuteError;
    using admin::MuteScope;
    auto& stats = mute_statistics_.values;
    kick_increment(stats[0]);
    const auto source = users::SessionId::from_value(actor);
    const auto destination = users::SessionId::from_value(target);
    const auto refused = [&](MuteError error) { kick_increment(stats[3]); return error; };
    if (!source) { return refused(MuteError::forbidden); }
    const auto mute_state = mute_core_.prepare(*source, destination, scope, enabled, now);
    if (const auto* error = std::get_if<MuteError>(&mute_state)) { return refused(*error); }

    const auto prepare = [&](std::string_view text, std::optional<std::string_view> command = {}) {
        auto message = localized_status(*StatusCode::parse("000"), text, command);
        auto wire = std::get<std::string>(serialize(message));
        return PreparedFrame{std::move(message), std::move(wire)};
    };
    PreparedFrame notice;
    std::optional<PreparedFrame> reply;
    try {
        auto description = enabled ? "Public and private chat muted" : "Public and private chat unmuted";
        if (scope == MuteScope::public_chat) { description = enabled ? "Public chat muted" : "Public chat unmuted"; }
        if (scope == MuteScope::private_chat) { description = enabled ? "Private chat muted" : "Private chat unmuted"; }
        notice = prepare(description);
        if (reply_to) { reply = prepare(enabled ? "User muted" : "User unmuted", "BMSG"); }
    } catch (const std::bad_alloc&) {
        kick_increment(stats[4]);
        return MuteError::resources;
    }

    if (sessions_.set_chat_mute(*destination, std::get<users::ChatMute>(mute_state), now)) {
        return refused(MuteError::invalid_time);
    }
    kick_increment(stats[enabled ? 1 : 2]);

    try {
        if (!enqueue_prepared(*peers_.at(target), std::move(notice.message), std::move(notice.wire), Completion::observe)) {
            kick_increment(stats[5]);
        }
    } catch (const std::bad_alloc&) {
        kick_increment(stats[5]);
    }
    if (reply) {
        try {
            (void)enqueue_prepared(*reply_to, std::move(reply->message), std::move(reply->wire), Completion::observe);
        } catch (const std::bad_alloc&) {
            force_close_for_output(*reply_to, users::CloseCause::internal_error);
        }
    }
    return MuteError::none;
}
void LoginHub::route_mute(Id id,const Message& message,users::TimePoint now) {
    using admin::MuteError;
    auto& sender = *peers_.at(id);
    auto text = std::string_view(message.parameters.front());
    const bool plain = message.parameters.size() == 1 && text.find('\n') == std::string_view::npos;
    const bool enabled = take_word(text) == "+mute";
    const auto scope_separator = text.find(' ');
    const auto name = text.substr(0, scope_separator);
    const auto scope = scope_separator == std::string_view::npos
        ? std::optional{admin::MuteScope::all} : admin::parse_mute_scope(text.substr(scope_separator + 1));
    auto result = MuteError::invalid_scope;
    if (plain && !name.empty() && scope) {
        const auto* target = sessions_.by_nickname(name);
        result = mute(id, target ? target->id().value() : 0, *scope, enabled, now, &sender);
    } else {
        kick_increment(mute_statistics_.values[0]);
        kick_increment(mute_statistics_.values[3]);
    }
    if (result == MuteError::none) { return; }
    const auto code = result == MuteError::forbidden ? "125" : "100";
    auto description = "Mute refused; use +mute or +unmute <nickname> [public|private|all]";
    if (result == MuteError::forbidden) { description = "Mute denied"; }
    if (result == MuteError::unavailable) { description = "Mute target unavailable"; }
    if (result == MuteError::resources) { description = "Mute temporarily unavailable"; }
    try {
        (void)enqueue(sender, localized_status(*StatusCode::parse(code), description, "BMSG"));
    } catch (const std::bad_alloc&) {
        force_close_for_output(sender, users::CloseCause::internal_error);
    }
}


} // namespace dc24h::adc
