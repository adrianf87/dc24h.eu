#include "output.hpp"
#include "dc24h/admin/moderation_reason.hpp"

namespace dc24h::adc {
using namespace login_detail;
using admin::HubCommand;
using logging::JsonCategory;

namespace {
constexpr std::array<std::string_view, 7> kick_outcomes{
    "applied", "forbidden", "unavailable", "invalid_time", "invalid_reason", "resources", "already_closing"};
constexpr std::array<std::string_view, 6> mute_outcomes{
    "applied", "forbidden", "unavailable", "invalid_time", "invalid_scope", "resources"};

} // namespace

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
