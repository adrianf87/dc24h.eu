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
                         MuteScope scope, users::TimePoint now) const noexcept {
    if (mute_scope_key(scope).empty()) { return MuteError::invalid_scope; }
    const auto source = sessions_.authenticated(actor);
    constexpr auto operation = security::ModerationOperation::mute;
    if (!source || actor == target || !security::actor_may(operation, source->role, policy_)) {
        return MuteError::forbidden;
    }
    const auto* destination = target ? sessions_.find(*target) : nullptr;
    if (!destination || !destination->ready()) { return MuteError::unavailable; }
    const auto auth = destination->authentication();
    security::ModerationTarget view;
    view.subject = security::ModerationSubject::session;
    view.role = auth ? auth->role : accounts::Role::guest;
    if (security::moderate(operation, {source->role}, view, policy_).refusal != security::ModerationRefusal::none) {
        return MuteError::forbidden;
    }
    if (now < source->established_at || now < destination->last_mutation()) { return MuteError::invalid_time; }
    return MuteError::none;
}
MuteError MuteCore::apply(users::SessionId actor,users::SessionId target,MuteScope scope,bool enabled,users::TimePoint now) noexcept {
    const auto error=check(actor,target,scope,now);if(error!=MuteError::none){return error;}
    auto state=sessions_.find(target)->chat_mute();
    if(scope!=MuteScope::private_chat){state.public_chat=enabled;}
    if(scope!=MuteScope::public_chat){state.private_chat=enabled;}
    return sessions_.set_chat_mute(target,state,now)?MuteError::invalid_time:MuteError::none;
}
}
