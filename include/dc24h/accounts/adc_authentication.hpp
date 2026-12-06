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
class AdcCredentialService final {
public:
    AdcCredentialService(database::Connection& connection,const AdcSecretKey& key) noexcept : connection_(connection),key_(key) {}
    // allow_same_password is an explicit trusted-installer opt-in used only to give the
    // Owner one password on the hub and in WebAdmin. The default keeps the byte-different rule.
    // session_cid explicitly requires no legacy identity mapping. Enrollment
    // without a mapping is also supported by default for every account role.
    // The verified CID belongs to the login session, never the account directory.
    void enroll(AccountId account,std::string_view account_password,std::string_view adc_password,Timestamp created_at,
                bool allow_same_password = false, bool session_cid = false);
    [[nodiscard]] StoredAccount enroll_pinger(AccountId account, std::string_view account_password, std::string_view adc_password,
        Timestamp created_at);
    // Install the initial WebAdmin Owner's password for hub login. A pending
    // bootstrap account becomes active with the credential in one transaction.
    [[nodiscard]] StoredAccount enroll_shared_owner(AccountId account, std::string_view password,
        Timestamp created_at, bool session_cid);
private:
    enum class Enrollment { separate_password, owner_password, shared_owner, pinger_password };
    StoredAccount enroll_credential(AccountId account, std::string_view account_password,
        std::string_view adc_password, Timestamp time, Enrollment mode, bool require_unmapped);
    database::Connection& connection_;
    const AdcSecretKey& key_;
};
// Bounded immutable startup snapshot of account policy, login nicknames and
// ciphertext, never stored CIDs. Reads SQL only in load(). prepare does not decrypt. Plaintext is
// decrypted and wiped only while opening one admitted challenge.
// Changes/revocations require a hub restart in this stage.
class AdcAuthenticationDirectory final : public adc::AuthenticationSource {
public:
    [[nodiscard]] static std::shared_ptr<const AdcAuthenticationDirectory> load(database::Connection& connection,
        std::shared_ptr<const AdcSecretKey> key,std::size_t max_accounts = 1024,bool require_tls = true);
    ~AdcAuthenticationDirectory() override;
    [[nodiscard]] adc::AuthenticationPreparation prepare(std::string_view nickname,std::string_view cid,
        users::Transport transport,adc::PasswordChallenge& challenge) const override;
    [[nodiscard]] bool is_pinger(std::string_view nickname) const noexcept override;
    [[nodiscard]] std::optional<adc::Message> open_challenge(std::uint64_t account,adc::PasswordChallenge& challenge) const override;
    [[nodiscard]] bool allows_identity(std::string_view nickname,std::string_view cid,
        std::optional<std::uint64_t> account) const noexcept override;
private:
    struct Impl;
    explicit AdcAuthenticationDirectory(std::unique_ptr<Impl> impl) noexcept;
    std::unique_ptr<Impl> impl_;
};
} // namespace dc24h::accounts
