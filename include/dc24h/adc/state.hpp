#pragma once

#include "dc24h/adc/parser.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <variant>

namespace dc24h::adc {

// Hub side of one ADC/ADCS connection; unrelated to the Core lifecycle.
// BASE hub connections have no DATA state (binary transfers require an extension).
enum class ConnectionState { protocol, identify, verify, synchronizing, normal, closing, disconnected };
enum class Direction { from_client, to_client };
enum class IdentityMode { guest, password_required };
enum class StateError {
    disconnected, invalid_message, invalid_type, invalid_state,
    invalid_sequence, wrong_source, wrong_target, unsupported_command
};
using StateResult = std::optional<StateError>; // nullopt = accepted

// Transport-independent, single-owner/thread, noncopyable and nonmovable.
// Accepts parsed or prepared messages. The stateless command profile is
// control_message(), applied before state and sequence checks. No payloads,
// PID/PAS, capabilities, users or credentials are retained. Rejection leaves
// all state unchanged.
class ConnectionStateMachine final {
public:
    ConnectionStateMachine() = default;
    ConnectionStateMachine(const ConnectionStateMachine&) = delete;
    ConnectionStateMachine& operator=(const ConnectionStateMachine&) = delete;
    ConnectionStateMachine(ConnectionStateMachine&&) = delete;
    ConnectionStateMachine& operator=(ConnectionStateMachine&&) = delete;

    [[nodiscard]] ConnectionState state() const noexcept { return state_; }
    [[nodiscard]] std::string_view sid() const noexcept { return sid_; }
    // Apply the same state and sequence rules as observe, without committing.
    [[nodiscard]] StateResult check(Direction direction, const Message& message) const;
    // Check the next serialized frame at the head of the queue, before I/O.
    [[nodiscard]] StateResult check_outbound(const Message& message) const;
    // to_client commits a complete ordered send, including the final LF.
    [[nodiscard]] StateResult observe(Direction direction, const Message& message);
    [[nodiscard]] StateResult keepalive() const noexcept;

    // Explicit application decisions; these methods do NOT perform validation.
    // Call only after successful feature/hash, identity or password checks.
    [[nodiscard]] StateResult approve_protocol() noexcept;
    [[nodiscard]] StateResult approve_identity(IdentityMode mode) noexcept;
    [[nodiscard]] StateResult approve_password() noexcept;
    // EOF, timeout, rejection or failed send. Terminal, idempotent; no reset.
    void disconnect() noexcept;

private:
    enum class Change { none, client_sup, hub_sup, bind_sid, identity_pending,
                        challenge_sent, password_pending, normal, closing, disconnect };
    [[nodiscard]] std::variant<Change, StateError> assess(Direction direction, const Message& message) const;
    ConnectionState state_{ConnectionState::protocol};
    std::string sid_;
    bool client_sup_{false};
    bool protocol_approved_{false};
    bool hub_sup_{false};
    bool identity_pending_{false};
    bool challenge_sent_{false};
    bool password_pending_{false};
};

} // namespace dc24h::adc
