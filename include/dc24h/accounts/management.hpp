#pragma once

#include "dc24h/accounts/repository.hpp"
#include <optional>
#include <string_view>

namespace dc24h::accounts {
struct OwnershipTransfer { StoredAccount former_owner, new_owner; };
enum class ManagementErrorKind { invalid_input, invalid_password, unauthorized, stale, invalid_record, crypto, schema };
class ManagementError final : public std::runtime_error {
public:
    explicit ManagementError(ManagementErrorKind kind);
    [[nodiscard]] ManagementErrorKind kind() const noexcept { return kind_; }
private:
    ManagementErrorKind kind_;
};
// Trusted synchronous maintenance API, never a reactor/public HTTP operation.
// Stop the hub before writes: startup directories retain old secrets/access.
// Existing-account operations atomically increment the target revision and delete
// its ADC credential. Creation inserts a new disabled account and verifier.
// Re-enroll a separate ADC password and restart before serving again.
// Borrowed plaintext stays caller-owned; the service wipes its verifier buffers.
// No migration, automatic retry, live grant or secret in the result.
class AccountManagementService final {
public:
    explicit AccountManagementService(database::Connection& connection) noexcept : connection_(connection) {}
    // A missing password is reserved for an actor authenticated by WebAdmin.
    // Recheck authority and the credential under the account lock.
    [[nodiscard]] StoredAccount create_account(const StoredAccount& actor,
        std::optional<std::string_view> actor_password, std::string_view name, std::string_view password, Timestamp created_at);
    [[nodiscard]] StoredAccount change_password(const StoredAccount& expected,
        std::optional<std::string_view> current_password, std::string_view new_password, Timestamp changed_at);
    // Stage IV only. Consume a delivered, still valid email reset token in the
    // same transaction as the password change.
    void recover_password(std::string_view token, std::string_view new_password);
    // Active administrative authority can manage strictly lower targets.
    // Reset leaves the target disabled.
    [[nodiscard]] StoredAccount disable_account(const StoredAccount& actor,
        std::optional<std::string_view> actor_password, const StoredAccount& expected, Timestamp changed_at);
    [[nodiscard]] StoredAccount reset_password(const StoredAccount& actor,
        std::optional<std::string_view> actor_password, const StoredAccount& expected,
        std::string_view new_password, Timestamp changed_at);
    [[nodiscard]] StoredAccount activate_account(const StoredAccount& actor,
        std::optional<std::string_view> actor_password, const StoredAccount& expected, Timestamp changed_at);
    // Stronger actor and strictly lower proposed rank. The proposed role must
    // differ from the current role. Disables the target and removes ADC
    // credentials; ownership bootstrap/transfer is not this operation.
    [[nodiscard]] StoredAccount change_role(const StoredAccount& actor,
        std::optional<std::string_view> actor_password, const StoredAccount& expected, Role role, Timestamp changed_at);
    // Local trusted provisioning only, never exposed through HTTP. First Owner
    // is active with a separate account password and no ADC identity/credential.
    // Stage IV supplies the mailbox for a disabled Owner pending verification.
    // Hub bootstrap refuses an existing Hub Owner, including disabled ones, and
    // also refuses a shared Owner that already holds the mailbox and an ADC
    // credential. Stage IV bootstrap refuses an existing initial_owner mailbox.
    // A WebAdmin-only Owner does not block Hub Owner bootstrap. No schema changes.
    [[nodiscard]] StoredAccount bootstrap_owner(std::string_view name,
        std::string_view password, Timestamp created_at, std::optional<std::string_view> stage4_email = std::nullopt);
    // Both active snapshots and password proofs are required. Target must be an
    // Administrator. Atomically makes target active Owner, actor disabled Admin,
    // increments both revisions and deletes both ADC credentials.
    // When Stage IV mailboxes exist, a Hub Owner transfer leaves them in place.
    // A WebAdmin-only Owner is refused while another Owner exists. Transfer of
    // the sole shared Owner moves the initial_owner mailbox to a successor that
    // has no email row, in the same transaction.
    [[nodiscard]] OwnershipTransfer transfer_ownership(const StoredAccount& owner,
        std::string_view owner_password, const StoredAccount& successor,
        std::string_view successor_password, Timestamp changed_at);
private:
    enum class Action { change, disable, reset, activate, role };
    [[nodiscard]] StoredAccount perform(Action action, const StoredAccount& actor,
        std::optional<std::string_view> proof, const StoredAccount& target, std::string_view replacement, Timestamp changed_at,
        Role role = Role::registered, const database::Bytes& recovery_digest = {});
    database::Connection& connection_;
};
} // namespace dc24h::accounts
