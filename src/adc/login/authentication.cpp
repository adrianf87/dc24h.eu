#include "output.hpp"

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

void LoginHub::replace_authentication(std::shared_ptr<const AuthenticationSource> policy) {
    const bool available = bool(policy);
    if (available == authentication_available_ &&
        (!available || policy == limits_.authentication)) { return; }
    if (!available && !limits_.authentication) { return; }
    const auto previous = limits_.authentication;
    if (available) { limits_.authentication = std::move(policy); }
    authentication_available_ = available;

    std::vector<RoleUpdate> updates;
    const auto revoke = [this](Peer& peer) {
        peer.authentication.cancel();
        const auto now = std::max(users::Clock::now(), peer.lifecycle.last_mutation());
        check_model(sessions_.force_close(peer.lifecycle.id(), users::CloseCause::authentication_revoked, now));
    };
    for (auto& [id, owned] : peers_) {
        auto& peer = *owned;
        if (peer.lifecycle.closing() || peer.lifecycle.immediate() || !peer.session.info()) { continue; }
        const auto& info = *peer.session.info();
        const auto nickname = *info.field("NI");
        auto account = peer.pending_account;
        if (const auto auth = peer.lifecycle.authentication()) { account = auth->account_id.value(); }
        else if (peer.verified_account) { account = peer.verified_account->value(); }

        if (!account && limits_.authentication->allows_identity(nickname, *info.field("ID"), {})) { continue; }
        std::optional<accounts::Role> role;
        if (available && account && previous) {
            role = limits_.authentication->revalidate(*previous, nickname, peer.lifecycle.transport(), *account);
        }
        if (role && *role == peer.authentication_role) { continue; }

        // A pending login may already have queued a welcome with the old role.
        // Cancel it before it can become ready. A ready user can change in place.
        if (role && peer.lifecycle.ready() && *role != accounts::Role::pinger) {
            try {
                if (auto update = prepare_role_update(peer, *role)) {
                    updates.push_back(std::move(*update));
                    continue;
                }
            } catch (const std::bad_alloc&) {
                // A failed update still owns its old reservation until cleanup.
            }
        }
        revoke(peer);
    }
    if (updates.empty()) { return; }
    std::ranges::sort(updates, {}, [](const auto& update) { return update.peer->lifecycle.id().value(); });
    std::vector<users::AuthenticatedRoleChange> requests;
    const auto now = users::Clock::now();
    try {
        requests.reserve(updates.size());
        for (const auto& update : updates) {
            const auto time = std::max(now, update.peer->lifecycle.last_mutation());
            requests.push_back({update.peer->lifecycle.id(), update.role, time});
        }
        sessions_.update_authenticated_roles(requests);
    } catch (const std::bad_alloc&) {
        for (const auto& update : updates) { revoke(*update.peer); }
        return;
    }

    // Install every accepted role before relaying any frame. A relay can close
    // recipients under output pressure, and they must release the correct slot.
    for (std::size_t index = 0; index < updates.size(); ++index) {
        const auto& update = updates[index];
        auto& peer = *update.peer;
        if (const auto& error = requests[index].error) {
            if (const auto* failure = std::get_if<users::RegistryError>(&*error);
                failure && *failure == users::RegistryError::role_capacity_reached) {
                note_capacity_denial(users::CapacityDenialTracker::Gate::role_change, now);
            }
            revoke(peer);
        } else {
            // Public metadata and verified role change together. Keep the
            // lifetime's permission overrides, rate limits and mute state.
            peer.authentication_role = update.role;
            peer.session.info_->authenticated_role_ = update.role;
            peer.public_inf.reset();
        }
    }
    for (const auto& update : updates) {
        if (update.announcement && update.peer->lifecycle.ready()) {
            relay(*update.peer, update.announcement, true);
        }
    }
}

std::optional<LoginHub::RoleUpdate> LoginHub::prepare_role_update(Peer& peer, accounts::Role role) const {
    const auto& previous = *peer.session.info();
    const auto share = limits_.hub_profile.share_limits.effective(role);
    if (share.violation(previous.integer("SS").value_or(0))) { return {}; }

    auto candidate = previous;
    candidate.authenticated_role_ = role;
    Message delta{MessageType::broadcast, "INF", Command::inf, candidate.source().str(), {}, {}, {}, 0};
    for (const std::string_view field : {"CT", "DE"}) {
        auto parameter = candidate.public_parameter(field);
        if (parameter != previous.public_parameter(field)) {
            delta.parameters.push_back(parameter ? std::move(*parameter) : std::string(field));
        }
    }
    std::shared_ptr<const PreparedFrame> frame;
    if (!delta.parameters.empty()) {
        const auto snapshot = serialize(candidate.public_message(candidate.source()));
        const auto* complete = std::get_if<std::string>(&snapshot);
        if (!complete || complete->size() > limits_.output_per_client) { return {}; }
        auto encoded = serialize(delta);
        auto* wire = std::get_if<std::string>(&encoded);
        if (!wire) { return {}; }
        frame = std::make_shared<const PreparedFrame>(PreparedFrame{std::move(delta), std::move(*wire)});
    }

    return RoleUpdate{&peer, role, std::move(frame)};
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
