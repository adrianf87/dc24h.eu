#include "internal.hpp"

namespace dc24h::adc {
using namespace login_detail;
using admin::HubCommand;
using logging::JsonCategory;

bool LoginHub::needs_identity_check(Id id, const Message& message) const {
    const auto& peer = *peers_.at(id);
    return !peer.lifecycle.closing() && !peer.lifecycle.immediate() && peer.session.state() == ConnectionState::identify &&
        !peer.session.info() && message.kind == Command::inf && message.command == "INF" &&
        message.type == MessageType::broadcast;
}

void LoginHub::limit_authentication(Peer& peer) {
    reject(peer,"223",{}, {},users::CloseCause::authentication_limit);
}


std::optional<users::AuthSession> LoginHub::authenticated_session(Id id) const noexcept {
    const auto key = users::SessionId::from_value(id);
    return key ? sessions_.authenticated(*key) : std::nullopt;
}
std::optional<std::uint64_t> LoginHub::authenticated_account(Id id) const {
    const auto auth = authenticated_session(id);
    return auth ? std::optional<std::uint64_t>{auth->account_id.value()} : std::nullopt;
}
bool LoginHub::revoke_auth_session(Id id, users::TimePoint now) noexcept {
    const auto auth = authenticated_session(id);
    if (!auth || sessions_.force_close(auth->session_id,users::CloseCause::authentication_revoked,now)) { return false; }
    (void)search_.forget_searches(auth->session_id);
    return true;
}
bool LoginHub::role_allows(Id id, security::Permission permission) const noexcept {
    const auto key=users::SessionId::from_value(id);
    const auto* model=key?sessions_.find(*key):nullptr;
    if(!model||!model->ready()){return false;}
    const auto auth=model->authentication();
    return security::allows(auth?auth->role:accounts::Role::guest,permission,limits_.roles);
}
bool LoginHub::revoke_auth_session_as(Id actor, Id target, users::TimePoint now) noexcept {
    const auto source = authenticated_session(actor);
    const auto key=users::SessionId::from_value(target);
    const auto* destination=key?sessions_.find(*key):nullptr;
    if(actor==target||!source||!destination||!destination->ready()||now<source->established_at){return false;}
    const auto auth=destination->authentication();
    security::ModerationTarget view;
    view.subject=security::ModerationSubject::session;
    view.role=auth?auth->role:accounts::Role::guest;
    view.same_actor=auth&&auth->account_id==source->account_id;
    if(security::moderate(security::ModerationOperation::kick,{source->role},view,limits_.roles).refusal!=security::ModerationRefusal::none){return false;}
    if(sessions_.force_close(*key,users::CloseCause::authentication_revoked,now)){return false;}
    (void)search_.forget_searches(*key);return true;
}

} // namespace dc24h::adc
