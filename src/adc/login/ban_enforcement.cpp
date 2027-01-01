#include "output.hpp"

namespace dc24h::adc {
using namespace login_detail;
using logging::JsonCategory;

namespace {
std::optional<std::uint64_t> moderation_number(std::string_view text) noexcept {
    std::uint64_t value{};
    if(text.empty()||text.front()=='0'){return {};}
    const auto [end,error]=std::from_chars(text.data(),text.data()+text.size(),value);
    if(error!=std::errc{}||end!=text.data()+text.size()||value==0||value>std::uint64_t(std::numeric_limits<std::int64_t>::max())){return {};}
    return value;
}
}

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

} // namespace dc24h::adc
