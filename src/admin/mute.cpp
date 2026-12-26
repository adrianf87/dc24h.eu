#include "dc24h/admin/mute.hpp"
#include "dc24h/security/moderation.hpp"
namespace dc24h::admin {
std::string_view mute_scope_key(MuteScope scope) noexcept {
    switch(scope){case MuteScope::public_chat:return "public";case MuteScope::private_chat:return "private";case MuteScope::all:return "all";}return {};
}
std::optional<MuteScope> parse_mute_scope(std::string_view key) noexcept {
    for(auto scope:{MuteScope::public_chat,MuteScope::private_chat,MuteScope::all}){if(mute_scope_key(scope)==key){return scope;}}return {};
}
MuteError MuteCore::check(users::SessionId actor, std::optional<users::SessionId> target,
                         MuteScope scope, users::TimePoint now, bool enabled) const noexcept {
    if (mute_scope_key(scope).empty()) { return MuteError::invalid_scope; }
    const auto source = sessions_.authenticated(actor);
    const auto operation = enabled ? security::ModerationOperation::mute : security::ModerationOperation::unmute;
    if (!source) { return MuteError::forbidden; }
    const auto* destination = target ? sessions_.find(*target) : nullptr;
    if (!destination || !destination->ready()) {
        return security::actor_may(operation, source->role, policy_) ? MuteError::unavailable : MuteError::forbidden;
    }
    const auto auth = destination->authentication();
    security::ModerationTarget view;
    view.subject = security::ModerationSubject::session;
    view.role = auth ? auth->role : accounts::Role::guest;
    view.same_actor = auth && auth->account_id == source->account_id;
    if (security::moderate(operation, {source->role}, view, policy_).refusal != security::ModerationRefusal::none) {
        return MuteError::forbidden;
    }
    if (now < source->established_at || now < destination->last_mutation()) { return MuteError::invalid_time; }
    return MuteError::none;
}
std::variant<users::ChatMute, MuteError> MuteCore::prepare(users::SessionId actor,
    std::optional<users::SessionId> target, MuteScope scope, bool enabled, users::TimePoint now) const noexcept {
    const auto error = check(actor, target, scope, now, enabled);
    if (error != MuteError::none) { return error; }
    auto state = sessions_.find(*target)->chat_mute();
    if (scope != MuteScope::private_chat) { state.public_chat = enabled; }
    if (scope != MuteScope::public_chat) { state.private_chat = enabled; }
    return state;
}
MuteError MuteCore::apply(users::SessionId actor,users::SessionId target,MuteScope scope,bool enabled,users::TimePoint now) noexcept {
    const auto prepared = prepare(actor, target, scope, enabled, now);
    if (const auto* error = std::get_if<MuteError>(&prepared)) { return *error; }
    return sessions_.set_chat_mute(target, std::get<users::ChatMute>(prepared), now) ? MuteError::invalid_time : MuteError::none;
}
}
