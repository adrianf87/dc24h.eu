#pragma once

#include "dc24h/accounts/account.hpp"
#include "dc24h/adc/sid_session.hpp"
#include "dc24h/adc/tiger_identity.hpp"

#include <array>
#include <cstddef>
#include <map>

namespace dc24h::adc {
inline constexpr std::size_t max_info_bytes = 4096; // Sum of retained field names/values.
inline constexpr std::size_t max_nick_bytes = 64;
enum class InfError {
    invalid_message, wrong_source, duplicate_field, missing_identity, invalid_cid,
    invalid_pid, cid_mismatch, invalid_nick, invalid_text, invalid_integer,
    invalid_ip, invalid_features, privilege_claim, field_limit,
    immutable_identity, unexpected_pid, unsupported_hash, crypto_unavailable
};
[[nodiscard]] std::string_view inf_status_code(InfError error) noexcept;
struct InfFieldFailure {
    std::array<char, 2> name{};
    bool missing{};
    [[nodiscard]] std::string_view field() const noexcept {
        return name[0] == '\0' ? std::string_view{} : std::string_view{name.data(), name.size()};
    }
};
// The hub's local command bot uses the same public role flags as an Owner.
[[nodiscard]] Message command_bot_information(Sid source, std::string_view cid, std::string_view nickname,
                                              std::string_view description);

// Validated client metadata. Never contains PD or unknown extension fields.
class ClientInfo final {
public:
    ClientInfo(const ClientInfo&) = default;
    ClientInfo(ClientInfo&&) noexcept = default;
    ClientInfo& operator=(const ClientInfo&) = default;
    ClientInfo& operator=(ClientInfo&&) noexcept = default;
    ~ClientInfo() = default;
    [[nodiscard]] Sid source() const noexcept { return source_; }
    [[nodiscard]] std::optional<std::string_view> field(std::string_view name) const noexcept;
    [[nodiscard]] std::optional<std::int64_t> integer(std::string_view name) const noexcept;
    // A declared U4/U6 is published as zero until its address is usable.
    [[nodiscard]] std::optional<std::int64_t> public_udp_port(std::string_view name) const noexcept;
    [[nodiscard]] std::optional<VerifiedIdentity> identity() const noexcept { return identity_; }
    [[nodiscard]] accounts::Role authenticated_role() const noexcept { return authenticated_role_; }
    [[nodiscard]] std::optional<std::string> public_parameter(std::string_view name) const;
    [[nodiscard]] Message public_message(Sid source) const;
    [[nodiscard]] std::size_t bytes() const noexcept;
    friend bool operator==(const ClientInfo&, const ClientInfo&) = default;
private:
    friend class InfValidator;
    friend class ClientSession;
    friend class LoginHub;
    explicit ClientInfo(Sid source) : source_(source) {}
    Sid source_;
    std::map<std::string, std::string, std::less<>> fields_;
    std::optional<VerifiedIdentity> identity_;
    accounts::Role authenticated_role_{accounts::Role::guest};
};

// Trusted kernel peer address is numeric, without port/zone; constructor rejects
// invalid addresses. IPv4-mapped IPv6 peers are normalized to IPv4.
class InfValidator final {
public:
    explicit InfValidator(std::string_view peer_address);
    // Validate parser-produced, decoded BINF. The first snapshot requires
    // ID/PD/NI. Updates must use the same source SID and preserve ID.
    [[nodiscard]] std::variant<ClientInfo, InfError> validate(const Message& message, Sid source,
        SessionHash hash, const ClientInfo* previous = nullptr, InfFieldFailure* failure = nullptr) const;
    [[nodiscard]] std::string peer_ip_parameter() const;
private:
    int family_;
    std::array<unsigned char, 16> address_{};
};

using ClientSessionError = std::variant<StateError, SupportError, SidError, InfError>;
using ClientSessionResult = std::optional<ClientSessionError>;
// INF/SID/SUP/state composition. Registry uniqueness/admission and passwords
// remain external decisions; no sockets, dispatch, SQL or logger dependencies.
class ClientSession final {
public:
    ClientSession(std::shared_ptr<SidPool> pool, std::string_view peer_address, SupportPolicy policy = {});
    ClientSession(const ClientSession&) = delete;
    ClientSession& operator=(const ClientSession&) = delete;
    ClientSession(ClientSession&&) = delete;
    ClientSession& operator=(ClientSession&&) = delete;
    [[nodiscard]] ClientSessionResult check_outbound(const Message& message) const;
    [[nodiscard]] ClientSessionResult observe(Direction direction, const Message& message, InfFieldFailure* failure = nullptr);
    [[nodiscard]] ClientSessionResult approve_identity(IdentityMode mode) noexcept;
    // The caller verifies PAS and supplies the authorized account role.
    [[nodiscard]] StateResult approve_password(accounts::Role role = accounts::Role::registered) noexcept;
    [[nodiscard]] std::optional<SidError> prepare_sid() noexcept { return session_.prepare_sid(); }
    [[nodiscard]] std::optional<Message> sid_reply() const { return session_.sid_reply(); }
    [[nodiscard]] std::optional<std::string> sid_reply_line() const { return session_.sid_reply_line(); }
    [[nodiscard]] ConnectionState state() const noexcept { return session_.state(); }
    [[nodiscard]] std::string_view sid() const noexcept { return session_.sid(); }
    [[nodiscard]] const SupportNegotiation& support() const noexcept { return session_.support(); }
    [[nodiscard]] const std::optional<ClientInfo>& info() const noexcept { return info_; }
    [[nodiscard]] StateResult keepalive() const noexcept { return session_.keepalive(); }
    void disconnect() noexcept;
private:
    friend class InfUpdates;
    // Ready-state staging for the transactional live INF updater. These do not
    // expose mutable metadata or bypass the validator's public-field policy.
    friend class LoginHub;
    [[nodiscard]] ClientSessionResult check_inbound_inf(const Message& message) const;
    [[nodiscard]] std::variant<ClientInfo, ClientSessionError> prepare_update(const Message& message, InfFieldFailure* failure) const;
    void commit_update(ClientInfo info) noexcept;
    SidSession session_;
    InfValidator validator_;
    std::optional<ClientInfo> info_;
};
} // namespace dc24h::adc
