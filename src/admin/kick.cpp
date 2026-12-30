#include "dc24h/admin/kick.hpp"
#include "dc24h/security/moderation.hpp"
#include <openssl/rand.h>
#include <stdexcept>
namespace dc24h::admin {
std::string make_moderation_instance() {
    std::array<unsigned char, 16> random{};
    if (RAND_bytes(random.data(), static_cast<int>(random.size())) != 1) {
        throw std::runtime_error("Cannot initialize live moderation");
    }
    constexpr char hex[] = "0123456789abcdef";
    std::string instance;
    instance.reserve(2 * random.size());
    for (const auto byte : random) {
        instance += hex[byte >> 4];
        instance += hex[byte & 15];
    }
    return instance;
}
KickError KickCore::check(users::SessionId actor,users::SessionId target,users::TimePoint now) const noexcept {
    const auto source=sessions_.authenticated(actor);
    const auto* destination=sessions_.find(target);
    if(!source){return KickError::forbidden;}
    if(actor==target){return KickError::forbidden;}
    if(!destination||!destination->ready()){return KickError::unavailable;}
    if(now<source->established_at){return KickError::invalid_time;}
    const auto auth=destination->authentication();
    security::ModerationTarget view;
    view.subject=security::ModerationSubject::session;
    view.role=auth?auth->role:accounts::Role::guest;
    view.same_actor=auth&&auth->account_id==source->account_id;
    if(security::moderate(security::ModerationOperation::kick,{source->role},view,policy_).refusal!=security::ModerationRefusal::none){return KickError::forbidden;}
    return KickError::none;
}
KickError KickCore::check_verified(VerifiedKickActor actor,users::SessionId target) const noexcept {
    const auto* destination=sessions_.find(target);
    if(!destination||!destination->ready()){return KickError::unavailable;}
    const auto auth=destination->authentication();
    security::ModerationTarget view;
    view.subject=security::ModerationSubject::session;
    view.role=auth?auth->role:accounts::Role::guest;
    view.same_actor=auth&&auth->account_id==actor.account;
    return security::moderate(security::ModerationOperation::kick,{actor.role},view,policy_).refusal
        ==security::ModerationRefusal::none?KickError::none:KickError::forbidden;
}
KickError KickCore::apply_verified(VerifiedKickActor actor,users::SessionId target,users::TimePoint now) noexcept {
    const auto error=check_verified(actor,target);if(error!=KickError::none){return error;}
    if(sessions_.begin_close(target,users::CloseCause::kicked,now)){return KickError::invalid_time;}
    return KickError::none;
}
KickError KickCore::apply(users::SessionId actor,users::SessionId target,users::TimePoint now) noexcept {
    const auto error=check(actor,target,now);if(error!=KickError::none){return error;}
    if(sessions_.begin_close(target,users::CloseCause::kicked,now)){return KickError::invalid_time;}
    return KickError::none;
}
}
