#include "dc24h/adc/inf_updates.hpp"
#include "dc24h/adc/user.hpp"
#include "dc24h/adc/user_login.hpp"

#include <algorithm>
#include <type_traits>
#include <utility>

namespace dc24h::adc {
std::string_view inf_update_status(const InfUpdateFailure& error) noexcept {
    return std::visit([](const auto& value) -> std::string_view {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T,ClientSessionError>) {
            return std::visit([](auto inner) -> std::string_view {
                using E = decltype(inner);
                if constexpr (std::is_same_v<E,InfError>) { return inf_status_code(inner); }
                else if constexpr (std::is_same_v<E,StateError>) { return inner == StateError::invalid_state ? "244" : "240"; }
                else { return "240"; }
            },value);
        } else if constexpr (std::is_same_v<T,users::RegistryError> || std::is_same_v<T,users::SessionError>) {
            return user_login_status(value);
        } else if constexpr (std::is_same_v<T, users::ShareViolation>) {
            return "225";
        } else { return value == InfUpdateError::invalid_public_user ? "243" : "210"; }
    },error);
}
InfUpdateResult InfUpdates::apply(users::SessionId id, ClientSession& client,
        const Message& input, users::TimePoint now, const users::ShareLimits& share_limits, InfFieldFailure* failure) {
    static_assert(std::is_nothrow_move_constructible_v<InfUpdateResult>);
    auto prepared = prepare(id, client, input, failure);
    if (const auto* error = std::get_if<InfUpdateFailure>(&prepared)) { return *error; }
    auto& candidate = std::get<ClientInfo>(prepared);
    auto staged = stage(input, *client.info(), candidate, share_limits);
    if (const auto* error = std::get_if<InfUpdateFailure>(&staged)) { return *error; }
    auto& [user, delta] = std::get<StagedUpdate>(staged);
    if (const auto error = commit(id, client, std::move(candidate), std::move(user), now)) { return *error; }
    return AppliedInfUpdate{delta ? std::optional{std::move(delta->message)} : std::nullopt};
}

std::variant<ClientInfo, InfUpdateFailure> InfUpdates::prepare(users::SessionId id, const ClientSession& client,
        const Message& input, InfFieldFailure* failure) const {
    if (failure) { *failure = {}; }
    const auto* model = sessions_.find(id);
    if (!model) { return InfUpdateFailure{users::RegistryError::missing}; }
    if (!model->ready() || client.state() != ConnectionState::normal) {
        return InfUpdateFailure{users::SessionError::invalid_state};
    }
    const auto sid = Sid::parse(client.sid());
    if (!sid || !client.info()) { return InfUpdateFailure{InfUpdateError::identity_mismatch}; }
    const auto previous_user = user_from_info(*client.info(),*sid);
    if (!previous_user || !model->user() || *previous_user != *model->user()) {
        return InfUpdateFailure{InfUpdateError::identity_mismatch};
    }
    auto prepared = client.prepare_update(input, failure);
    if (const auto* error = std::get_if<ClientSessionError>(&prepared)) { return InfUpdateFailure{*error}; }
    return std::get<ClientInfo>(std::move(prepared));
}

std::variant<InfUpdates::StagedUpdate, InfUpdateFailure> InfUpdates::stage(const Message& input,
        const ClientInfo& current, const ClientInfo& candidate, const users::ShareLimits& share_limits) {
    const auto sid = candidate.source();
    auto user = user_from_info(candidate, sid);
    if (!user) { return InfUpdateFailure{InfUpdateError::invalid_public_user}; }

    Message delta{MessageType::broadcast,"INF",Command::inf,sid.str(),{},{},{},0};
    for (const auto& token : input.parameters) {
        const auto field = *parse_named_parameter(token); // Validated by prepare_update.
        if (field.name == "SS") {
            const auto allowed = share_limits.effective(candidate.authenticated_role());
            if (const auto violation = allowed.violation(candidate.integer("SS").value_or(0))) {
                return InfUpdateFailure{*violation};
            }
        }
        if (auto parameter = candidate.public_parameter(field.name)) {
            delta.parameters.push_back(std::move(*parameter));
        } else if (current.field(field.name)) {
            delta.parameters.emplace_back(field.name); // Explicit cancellation.
        }
    }
    for (const std::string_view name : {"U4", "U6"}) {
        if (candidate.public_udp_port(name) == current.public_udp_port(name)) { continue; }
        if (std::ranges::any_of(input.parameters, [name](const auto& token) { return token.starts_with(name); })) {
            continue; // An explicit port update already produced its projected field.
        }
        // An address-only change can disable or restore the declared port.
        if (auto parameter = candidate.public_parameter(name)) {
            delta.parameters.push_back(std::move(*parameter));
        }
    }
    std::optional<PreparedFrame> public_delta;
    if (!delta.parameters.empty()) {
        auto encoded = serialize(delta);
        auto* wire = std::get_if<std::string>(&encoded);
        if (!wire) { return InfUpdateFailure{InfUpdateError::invalid_output}; }
        public_delta.emplace(PreparedFrame{std::move(delta), std::move(*wire)});
    }
    return StagedUpdate{std::move(*user), std::move(public_delta)};
}

std::optional<InfUpdateFailure> InfUpdates::commit(users::SessionId id, ClientSession& client,
        ClientInfo candidate, users::User user, users::TimePoint now) {
    // Once the index changes, only nonthrowing moves remain.
    if (const auto error = sessions_.update_user(id, std::move(user), now)) {
        return std::visit([](auto value) -> InfUpdateFailure { return value; }, *error);
    }
    client.commit_update(std::move(candidate));
    return std::nullopt;
}
} // namespace dc24h::adc
