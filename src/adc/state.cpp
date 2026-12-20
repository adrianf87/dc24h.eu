#include "dc24h/adc/state.hpp"
#include "dc24h/adc/protocol_control.hpp"
#include "dc24h/adc/sid.hpp"
#include "dc24h/adc/status.hpp"
#include "dc24h/adc/msg.hpp"

#include <algorithm>
#include <initializer_list>

namespace dc24h::adc {
namespace {
bool is(MessageType type, std::initializer_list<MessageType> types) noexcept {
    return std::find(types.begin(), types.end(), type) != types.end();
}

bool valid_state(ConnectionState state, Direction direction, Command command) noexcept {
    if (command == Command::sta) {
        return state != ConnectionState::closing && state != ConnectionState::disconnected;
    }
    switch (state) {
    case ConnectionState::protocol: return command == Command::sup || command == Command::sid;
    case ConnectionState::identify: return command == Command::inf || command == Command::qui;
    case ConnectionState::verify:
        return command == Command::gpa || command == Command::pas || command == Command::qui;
    case ConnectionState::synchronizing:
        return direction == Direction::to_client && (command == Command::inf || command == Command::qui);
    case ConnectionState::normal:
        return command == Command::sup || command == Command::inf || command == Command::msg ||
               command == Command::sch || command == Command::res || command == Command::ctm ||
               command == Command::rcm || command == Command::qui;
    case ConnectionState::closing: return command == Command::qui;
    case ConnectionState::disconnected: return false;
    }
    return false;
}

} // namespace

std::variant<ConnectionStateMachine::Change, StateError>
ConnectionStateMachine::assess(Direction direction, const Message& message) const {
    if (state_ == ConnectionState::disconnected) { return StateError::disconnected; }
    const bool incoming = direction == Direction::from_client;
    if (state_ == ConnectionState::closing && (incoming || message.kind != Command::qui)) {
        return StateError::disconnected;
    }
    // Defense against inconsistent hand-built Message objects. Argument/text
    // syntax remains the parser's responsibility, not a second parser here.
    if (recognize_command(message.command) != message.kind) { return StateError::invalid_message; }
    switch (control_message(direction, message)) {
    case ControlCode::unsupported_command: return StateError::unsupported_command;
    case ControlCode::invalid_type: return StateError::invalid_type;
    case ControlCode::ok: break;
    }
    if (!valid_state(state_, direction, message.kind)) { return StateError::invalid_state; }
    const bool routed = is(message.type, {MessageType::broadcast, MessageType::direct,
                                         MessageType::echo, MessageType::feature});
    // HSTA/ISTA are valid during login. Relayed STA requires NORMAL.
    if (message.kind == Command::sta && routed && state_ != ConnectionState::normal) {
        return StateError::invalid_state;
    }
    if (incoming && routed && (sid_.empty() || message.source != sid_)) {
        return StateError::wrong_source;
    }
    if (!incoming && state_ == ConnectionState::normal &&
        (message.type == MessageType::direct || (message.type == MessageType::echo && message.source != sid_)) &&
        message.target != sid_) {
        return StateError::wrong_target;
    }

    if (message.kind == Command::msg && !std::holds_alternative<MsgView>(validate_msg(message))) {
        return StateError::invalid_message;
    }

    if (message.kind == Command::sta) {
        const auto status = validate_status(message);
        if (!std::holds_alternative<StatusView>(status)) {
            return StateError::invalid_message;
        }
        if (routed || std::get<StatusView>(status).code.severity() != Severity::fatal) { return Change::none; }
        // After a fatal ISTA, an assigned client may receive exactly its final IQUI.
        return incoming || sid_.empty() ? Change::disconnect : Change::closing;
    }
    if (state_ == ConnectionState::protocol) {
        if (message.kind == Command::sup) {
            if (incoming) {
                if (client_sup_) { return StateError::invalid_sequence; }
                return Change::client_sup;
            }
            if (!protocol_approved_ || hub_sup_) { return StateError::invalid_sequence; }
            return Change::hub_sup;
        }
        if (!hub_sup_) { return StateError::invalid_sequence; }
        if (message.parameters.empty() || !Sid::parse(message.parameters[0])) {
            return StateError::invalid_message;
        }
        return Change::bind_sid;
    }
    if (message.kind == Command::qui) {
        if (!std::holds_alternative<QuitView>(validate_quit(message))) {
            return StateError::invalid_message;
        }
        if (message.parameters[0] == sid_) { return Change::disconnect; }
        if (state_ == ConnectionState::closing) { return StateError::wrong_target; }
        return Change::none;
    }
    if (state_ == ConnectionState::identify) {
        if (incoming) {
            if (identity_pending_) { return StateError::invalid_sequence; }
            return Change::identity_pending;
        }
        if (message.type != MessageType::info) { return StateError::invalid_sequence; }
    }
    if (state_ == ConnectionState::verify) {
        if (message.kind == Command::gpa) {
            if (challenge_sent_) { return StateError::invalid_sequence; }
            return Change::challenge_sent;
        }
        if (!challenge_sent_ || password_pending_) { return StateError::invalid_sequence; }
        return Change::password_pending;
    }
    if (state_ == ConnectionState::synchronizing && message.kind == Command::inf &&
        message.type == MessageType::broadcast && message.source == sid_) {
        return Change::normal;
    }
    return Change::none;
}

StateResult ConnectionStateMachine::check(Direction direction, const Message& message) const {
    const auto decision = assess(direction, message);
    if (const auto* error = std::get_if<StateError>(&decision)) { return *error; }
    return std::nullopt;
}

StateResult ConnectionStateMachine::check_outbound(const Message& message) const {
    return check(Direction::to_client, message);
}

StateResult ConnectionStateMachine::observe(Direction direction, const Message& message) {
    const auto decision = assess(direction, message);
    if (const auto* error = std::get_if<StateError>(&decision)) { return *error; }
    switch (std::get<Change>(decision)) {
    case Change::none: break;
    case Change::client_sup: client_sup_ = true; break;
    case Change::hub_sup: hub_sup_ = true; break;
    case Change::bind_sid:
        sid_ = message.parameters[0]; // Allocate before mutating the state.
        state_ = ConnectionState::identify;
        break;
    case Change::identity_pending: identity_pending_ = true; break;
    case Change::challenge_sent: challenge_sent_ = true; break;
    case Change::password_pending: password_pending_ = true; break;
    case Change::normal: state_ = ConnectionState::normal; break;
    case Change::closing: state_ = ConnectionState::closing; break;
    case Change::disconnect: disconnect(); break;
    }
    return std::nullopt;
}

StateResult ConnectionStateMachine::keepalive() const noexcept {
    if (state_ == ConnectionState::closing || state_ == ConnectionState::disconnected) { return StateError::disconnected; }
    return std::nullopt;
}

StateResult ConnectionStateMachine::approve_protocol() noexcept {
    if (const auto error = keepalive()) { return error; }
    if (state_ != ConnectionState::protocol) { return StateError::invalid_state; }
    if (!client_sup_ || protocol_approved_) { return StateError::invalid_sequence; }
    protocol_approved_ = true;
    return std::nullopt;
}

StateResult ConnectionStateMachine::approve_identity(IdentityMode mode) noexcept {
    if (const auto error = keepalive()) { return error; }
    if (state_ != ConnectionState::identify) { return StateError::invalid_state; }
    if (!identity_pending_) { return StateError::invalid_sequence; }
    identity_pending_ = false;
    state_ = mode == IdentityMode::guest ? ConnectionState::synchronizing : ConnectionState::verify;
    return std::nullopt;
}

StateResult ConnectionStateMachine::approve_password() noexcept {
    if (const auto error = keepalive()) { return error; }
    if (state_ != ConnectionState::verify) { return StateError::invalid_state; }
    if (!password_pending_) { return StateError::invalid_sequence; }
    password_pending_ = false;
    state_ = ConnectionState::synchronizing;
    return std::nullopt;
}

void ConnectionStateMachine::disconnect() noexcept {
    state_ = ConnectionState::disconnected;
    client_sup_ = protocol_approved_ = hub_sup_ = identity_pending_ = false;
    challenge_sent_ = password_pending_ = false;
}

} // namespace dc24h::adc
