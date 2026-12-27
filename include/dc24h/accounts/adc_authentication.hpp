#pragma once
#include "dc24h/accounts/repository.hpp"
#include "dc24h/adc/authentication.hpp"
#include <memory>
#include <stdexcept>

namespace dc24h::accounts {
enum class AdcCredentialErrorKind { input, proof, conflict, mapping, schema, invalid_record, crypto, same_password };
class AdcCredentialError final : public std::runtime_error {
public:
    explicit AdcCredentialError(AdcCredentialErrorKind kind);
    [[nodiscard]] AdcCredentialErrorKind kind() const noexcept { return kind_; }
private:
    AdcCredentialErrorKind kind_;
};
// External 32-byte AES key, encoded as 64 lowercase hex characters in a private
// effective-UID-owned file. Never exported, copied, logged or stored in SQL.
class AdcSecretKey final {
public:
    [[nodiscard]] static std::shared_ptr<const AdcSecretKey> load(const std::string& path);
    ~AdcSecretKey();
    AdcSecretKey(const AdcSecretKey&) = delete;
    AdcSecretKey& operator=(const AdcSecretKey&) = delete;
private:
    AdcSecretKey() = default;
    friend class AdcCredentialService;
    friend class AdcAuthenticationDirectory;
    std::array<unsigned char,32> bytes_{};
};
// Trusted, synchronous administrator API. The caller authorizes enrollment;
// proof of the existing scrypt password is additionally required. The ADC
// password must differ byte for byte from that account password. No
// replacement/reset or public endpoint.
class IdentityKey;
class AdcCredentialService final {
public:
    AdcCredentialService(database::Connection& connection,const AdcSecretKey& key) noexcept : connection_(connection),key_(key) {}
    void enroll(AccountId account,std::string_view account_password,std::string_view adc_password,Timestamp created_at);
    [[nodiscard]] StoredAccount enroll_account(AccountId account, std::string_view account_password,
        std::string_view adc_password, Timestamp created_at);
    [[nodiscard]] StoredAccount enroll_pinger(AccountId account, std::string_view account_password, std::string_view adc_password,
        Timestamp created_at);
    // A mapped Owner binds the legacy identity in the enrollment transaction.
    // A pending shared Owner becomes active in the same transaction.
    [[nodiscard]] StoredAccount enroll_owner(AccountId account, std::string_view account_password,
        std::string_view adc_password, Timestamp created_at, bool shared, const IdentityKey* identity);
private:
    enum class Enrollment { separate_password, active_account, owner_password, shared_owner, pinger_password };
    StoredAccount enroll_credential(AccountId account, std::string_view account_password,
        std::string_view adc_password, Timestamp time, Enrollment mode, const IdentityKey* owner_identity = nullptr);
    database::Connection& connection_;
    const AdcSecretKey& key_;
};
// Bounded immutable snapshot of account policy, login nicknames and ciphertext.
// The SQL worker validates new ciphertext before publication. On the reactor
// plaintext is decrypted and wiped only while opening one admitted challenge.
class AdcAuthenticationDirectory final : public adc::AuthenticationSource {
public:
    [[nodiscard]] static std::shared_ptr<const AdcAuthenticationDirectory> load(database::Connection& connection,
        std::shared_ptr<const AdcSecretKey> key,std::size_t max_accounts = 1024,bool require_tls = true);
    // Returns null when the directory's effective policy has not changed.
    [[nodiscard]] std::shared_ptr<const AdcAuthenticationDirectory> reload(database::Connection& connection) const;
    ~AdcAuthenticationDirectory() override;
    [[nodiscard]] adc::AuthenticationPreparation prepare(std::string_view nickname,std::string_view cid,
        users::Transport transport,adc::PasswordChallenge& challenge) const override;
    [[nodiscard]] bool is_pinger(std::string_view nickname) const noexcept override;
    [[nodiscard]] std::optional<adc::Message> open_challenge(std::uint64_t account,adc::PasswordChallenge& challenge) const override;
    [[nodiscard]] bool allows_identity(std::string_view nickname,std::string_view cid,
        std::optional<std::uint64_t> account) const noexcept override;
    [[nodiscard]] std::optional<Role> revalidate(const adc::AuthenticationSource& previous, std::string_view nickname,
        users::Transport transport, std::uint64_t account) const noexcept override;
private:
    struct Impl;
    explicit AdcAuthenticationDirectory(std::unique_ptr<Impl> impl) noexcept;
    [[nodiscard]] static std::unique_ptr<Impl> read(database::Connection& connection,
        std::shared_ptr<const AdcSecretKey> key, std::size_t max_accounts, bool require_tls, const Impl* previous);
    std::unique_ptr<Impl> impl_;
};
} // namespace dc24h::accounts
