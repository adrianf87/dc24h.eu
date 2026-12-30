#include "output.hpp"
#include "dc24h/admin/moderation_reason.hpp"

namespace dc24h::adc {
using namespace login_detail;
using admin::HubCommand;
using admin::KickError;

namespace {
std::optional<std::uint64_t> record_number(std::string_view input) noexcept {
    std::uint64_t value{};
    const auto [end, error] = std::from_chars(input.data(), input.data() + input.size(), value);
    if (input.empty() || input.front() == '0' || error != std::errc{} || end != input.data() + input.size() ||
        value > std::uint64_t(std::numeric_limits<std::int64_t>::max())) { return {}; }
    return value;
}
}

bool LoginHub::queue_kick(users::AuthSession actor, Id target, std::string_view reason, std::string_view category) {
    auto job = std::make_shared<admin::LiveJob>();
    job->action = admin::LiveAction::kick;
    job->actor_session = actor.session_id.value();
    job->actor_account = actor.account_id.value();
    job->actor_role = actor.role;
    job->target = target;
    job->reason = reason;
    job->category = category;
    if (const auto identity = moderation_identity(target)) {
        job->kind = identity->kind;
        job->subject = identity->subject;
    }
    return limits_.moderation && limits_.moderation->submit(std::move(job));
}

KickError LoginHub::warn_verified(admin::VerifiedKickActor actor, Id target, std::string_view reason) {
    const auto key = users::SessionId::from_value(target);
    if (!key) { return KickError::unavailable; }
    const auto permitted = kick_core_.check_verified(actor, *key);
    if (permitted != KickError::none) { return permitted; }
    if (reason.empty() || reason.size() > admin::max_kick_reason_bytes || !text::valid_public_text(reason)) {
        return KickError::invalid_reason;
    }
    auto& peer = *peers_.at(target);
    if (!reply_to_command(peer, reason, OutputPolicy::best_effort)) { return KickError::resources; }
    peer.warning_at = bans::Directory::now();
    if (logger_) {
        logger_->event_json(logging::JsonCategory::admin, "moderation_warning", {
            {"actor_account_id", actor.account.value()}, {"target_connection_id", target},
        });
    }
    return KickError::none;
}

std::optional<bans::Timestamp> LoginHub::last_warning(Id target) const noexcept {
    const auto found = peers_.find(target);
    return found == peers_.end() || !found->second->lifecycle.ready() ? std::nullopt : found->second->warning_at;
}
KickError LoginHub::observe_flood(admin::VerifiedKickActor actor, Id target, std::string_view reason) {
    const auto now = users::Clock::now();
    if (flood_watches_.size() >= 32) {
        std::erase_if(flood_watches_, [&](const auto& entry) { return entry.second.deadline <= now; });
        if (flood_watches_.size() >= 32) { return KickError::resources; }
    }
    const auto warned = warn_verified(actor,target,reason);
    if (warned != KickError::none) { return warned; }
    flood_watches_.insert_or_assign(actor.account.value(),FloodWatch{target,peers_.at(target)->public_flood_rejections,
        chat_policy_sequence_,now + std::chrono::seconds(60),bans::Directory::now()+60});
    return KickError::none;
}
std::optional<LoginHub::FloodObservation> LoginHub::observed_flood(admin::VerifiedKickActor actor, Id target) const noexcept {
    const auto watch = flood_watches_.find(actor.account.value());
    const auto key = users::SessionId::from_value(target);
    if (watch == flood_watches_.end() || watch->second.target != target || watch->second.policy != chat_policy_sequence_ ||
        watch->second.deadline <= users::Clock::now() || !key || kick_core_.check_verified(actor,*key) != KickError::none) { return {}; }
    const auto peer = peers_.find(target);
    if (peer == peers_.end()) { return {}; }
    return FloodObservation{peer->second->public_flood_rejections-watch->second.initial_count,watch->second.ends_at};
}

void LoginHub::poll_scheduled_kicks() {
    const auto now = users::Clock::now();
    for (auto it = delayed_kicks_.begin(); it != delayed_kicks_.end();) {
        const auto id = it->first;
        auto& delayed = it->second;
        const auto actor = authenticated_session(id);
        const auto target = users::SessionId::from_value(delayed.target);
        if (!actor || !target || kick_core_.check(actor->session_id, *target, now) != KickError::none ||
            !kick_duty_allows(actor->account_id.value(), "adc")) {
            if (actor) { (void)reply_to_command(*peers_.at(id), "Scheduled kick expired"); }
            it = delayed_kicks_.erase(it);
            continue;
        }
        if (now < delayed.due) { ++it; continue; }
        try {
            const bool started = limits_.moderation ? queue_kick(*actor, delayed.target, delayed.reason, delayed.category) :
                kick(id, delayed.target, delayed.reason, now) == KickError::none;
            (void)reply_to_command(*peers_.at(id), started ? "Scheduled kick submitted" : "Scheduled kick refused");
        } catch (const std::bad_alloc&) {
            (void)sessions_.force_close(actor->session_id, users::CloseCause::internal_error, now);
        }
        it = delayed_kicks_.erase(it);
    }
}

void LoginHub::route_moderation_command(Id id, const Message& message, HubCommand command, users::TimePoint now,
    bool plain_bot_message) {
    auto& sender = *peers_.at(id);
    try {
        const auto reply = [&](std::string_view value) { (void)reply_to_command(sender, value); };
        auto input = std::string_view(message.parameters.front());
        (void)take_word(input);
        const auto actor = authenticated_session(id);
        if (!actor || (message.parameters.size() != 1 && !plain_bot_message) ||
            !text::valid_public_text(input) || input.size() > 350) { reply("Moderation refused"); return; }
        if (command == HubCommand::modstatus) {
            const auto type = take_word(input);
            const auto record = record_number(take_word(input));
            const bool kick = type == "kick";
            const auto permission = kick ? security::Permission::revoke_sessions : security::Permission::ban_users;
            if (!limits_.moderation || !record || !input.empty() || (!kick && type != "ban") ||
                !security::allows(actor->role, permission, limits_.roles)) {
                reply("Use !modstatus <kick|ban> <id> with moderation permission"); return;
            }
            auto job = std::make_shared<admin::LiveJob>();
            job->action = kick ? admin::LiveAction::kick_status : admin::LiveAction::ban_status;
            job->actor_session = id;
            job->actor_account = actor->account_id.value();
            job->actor_role = actor->role;
            job->target = *record;
            if (!limits_.moderation->submit(std::move(job))) { reply("Moderation busy"); }
            return;
        }
        if (!security::allows(actor->role, security::Permission::revoke_sessions, limits_.roles)) {
            reply("Moderation refused"); return;
        }
        if (command == HubCommand::kickcancel) {
            if (!input.empty()) { reply("Use !kickcancel"); return; }
            reply(delayed_kicks_.erase(id) ? "Scheduled kick canceled" : "No scheduled kick");
            return;
        }
        if (!kick_duty_allows(actor->account_id.value(), "adc")) {
            reply("Moderation duty does not permit this action");
            return;
        }
        const auto subject = take_word(input);
        const auto* target = sessions_.by_nickname(subject);
        if (command == HubCommand::kickconfirm) {
            const auto token = record_number(subject);
            const auto preview = sender.kick_preview;
            if (!preview || !token || preview->target != *token || preview->expires <= now) {
                sender.kick_preview.reset();
                reply("Session check expired; use !kickcheck"); return;
            }
            const auto key = users::SessionId::from_value(preview->target);
            target = key ? sessions_.find(*key) : nullptr;
            if (preview->conditional) {
                if (!target || preview->policy_sequence != chat_policy_sequence_ ||
                    kick_core_.check(actor->session_id, target->id(), now) != KickError::none) {
                    sender.kick_preview.reset();
                    reply("Flood observation ended; check the current session"); return;
                }
                const auto observed = peers_.at(preview->target)->public_flood_rejections - preview->baseline;
                if (observed < 3) { reply("Flood observation: " + std::to_string(observed) + " of 3 public messages refused"); return; }
            }
            sender.kick_preview.reset();
        }
        if (!target || kick_core_.check(actor->session_id, target->id(), now) != KickError::none) {
            reply(command == HubCommand::kickconfirm ? "Previewed session ended or permission changed" : "Target unavailable or action denied");
            return;
        }
        auto& target_peer = *peers_.at(target->id().value());
        const auto target_id = target->id().value();
        if (command == HubCommand::kickcheck) {
            if (!input.empty()) { reply("Use !kickcheck <nickname>"); return; }
            sender.kick_preview = Peer::KickPreview{target_id, now + std::chrono::seconds(30)};
            const auto auth = target->authentication();
            const auto age = std::chrono::duration_cast<std::chrono::seconds>(now - *target->timeline().ready).count();
            reply(std::string(target->identity()->nickname()) + " | " +
                std::string(accounts::role_key(auth ? auth->role : accounts::Role::guest)) +
                (target->transport() == users::Transport::adcs ? " | ADCS | " : " | ADC | ") +
                std::to_string(std::max<std::int64_t>(0, age)) + " s | !kickconfirm " + std::to_string(target_id));
            return;
        }
        auto category = std::string_view{"other"};
        if (input.starts_with('@')) {
            auto remainder = input;
            if (const auto* preset = admin::moderation_reason(take_word(remainder).substr(1))) {
                category = preset->code;
                input = remainder.empty() ? (limits_.hub_profile.language_code() == "pl" ? preset->polish : preset->english) : remainder;
            }
        }
        if (input.size() > admin::max_kick_reason_bytes || (input.empty() && command != HubCommand::kickconfirm)) {
            reply("Invalid moderation reason"); return;
        }
        if (command == HubCommand::warn || command == HubCommand::kickwatch) {
            if (warn_verified({actor->account_id, actor->role}, target_id, input) != KickError::none) {
                reply("Warning unavailable"); return;
            }
            if (command == HubCommand::kickwatch) {
                sender.kick_preview = Peer::KickPreview{target_id, now + std::chrono::seconds(60), true,
                    target_peer.public_flood_rejections, chat_policy_sequence_};
                reply("Observing public chat for 60 s; check with !kickconfirm " + std::to_string(target_id));
            } else { reply("Private warning queued"); }
        } else if (command == HubCommand::kicklater) {
            if (delayed_kicks_.size() >= 32 || delayed_kicks_.contains(id)) {
                reply("Cancel the scheduled kick or wait for capacity"); return;
            }
            delayed_kicks_.emplace(id, DelayedKick{target_id, now + std::chrono::seconds(20), std::string(input), std::string(category)});
            reply("Kick scheduled in 20 s; cancel with !kickcancel");
        } else if (limits_.moderation) {
            reply(queue_kick(*actor, target_id, input, category) ? "Kick queued; awaiting audit" : "Moderation busy");
        } else {
            reply(kick(id, target_id, input, now) == KickError::none ? "User kicked" : "Kick refused");
        }
    } catch (const std::bad_alloc&) {
        (void)sessions_.force_close(sender.lifecycle.id(), users::CloseCause::internal_error, now);
    }
}

} // namespace dc24h::adc
