#pragma once

#include "dc24h/accounts/account.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace dc24h::users {
// Positive ceilings, shared by ADC and ADCS. Defaults preserve the existing
// network cap; a larger user ceiling never raises the session/connection cap.
struct Limits {
    static constexpr std::size_t max_capacity = 65535;
    std::size_t max_sessions{max_capacity};
    std::size_t max_users{max_capacity};
    // Indexed by accounts::role_catalog. Zero disables the additional role cap.
    std::array<std::size_t, accounts::role_catalog.size()> max_users_by_rank{};
    [[nodiscard]] Limits bounded_by(std::size_t max_connections) const;
    friend bool operator==(const Limits&, const Limits&) = default;
};
void validate(const Limits& limits);

// Owner-thread sample. Reservations can exceed a newly lowered limit.
struct CapacityUsage {
    struct Slots {
        std::size_t maximum{}, reserved{};
        [[nodiscard]] std::size_t available() const noexcept { return maximum - std::min(maximum, reserved); }
        friend bool operator==(const Slots&, const Slots&) = default;
    };
    Slots sessions, global;
    std::array<Slots, accounts::role_catalog.size()> by_rank{};
    std::size_t adc_sessions{}, adcs_sessions{};
    friend bool operator==(const CapacityUsage&, const CapacityUsage&) = default;
};

struct CapacityDenials {
    struct Counter {
        std::uint64_t total{}, last_minute{};
        friend bool operator==(const Counter&, const Counter&) = default;
    };
    Counter connections, sessions, global, role_changes, welcome_output, pending_logins, tls_handshakes;
    std::array<Counter, accounts::role_catalog.size()> by_rank{};
    friend bool operator==(const CapacityDenials&, const CapacityDenials&) = default;
};

struct CapacityPressure {
    static constexpr std::size_t threshold_percent = 90;
    std::uint64_t sessions_seconds{}, global_seconds{};
    friend bool operator==(const CapacityPressure&, const CapacityPressure&) = default;
};

struct CapacityOutput {
    std::size_t per_client_bytes{}, total_bytes{}, queued_bytes{};
    friend bool operator==(const CapacityOutput&, const CapacityOutput&) = default;
};

struct CapacityNegotiation {
    CapacityUsage::Slots pending_logins;
    std::optional<CapacityUsage::Slots> tls_handshakes;
    friend bool operator==(const CapacityNegotiation&, const CapacityNegotiation&) = default;
};

enum class AdmissionPause { rate, descriptors, resources };

struct CapacityAdmission {
    std::optional<AdmissionPause> paused;
    std::uint64_t descriptor_pauses{}, resource_pauses{};
    std::optional<std::uint64_t> descriptor_limit;
    void pause(AdmissionPause reason) noexcept;
    friend bool operator==(const CapacityAdmission&, const CapacityAdmission&) = default;
};

struct CapacityStatus {
    CapacityUsage usage;
    CapacityDenials denials;
    CapacityPressure pressure;
    CapacityOutput output;
    std::uint64_t applied_revision{};
    CapacityNegotiation negotiation;
    CapacityAdmission admission{};
    friend bool operator==(const CapacityStatus&, const CapacityStatus&) = default;
};

// Used on the reactor thread. Keep one bounded window for all admission gates.
class CapacityDenialTracker {
public:
    using TimePoint = std::chrono::steady_clock::time_point;
    enum class Gate { connection, session, global, role_change, welcome_output, pending_login, tls_handshake };
    void record(Gate gate, TimePoint now) noexcept;
    void record_role(accounts::Role role, TimePoint now) noexcept;
    [[nodiscard]] CapacityDenials sample(TimePoint now) noexcept;
private:
    static constexpr std::size_t gate_count = static_cast<std::size_t>(Gate::tls_handshake) + 1;
    static constexpr std::size_t window_seconds = 60;
    using Counts = std::array<std::uint64_t, gate_count + accounts::role_catalog.size()>;
    using Second = std::chrono::time_point<std::chrono::steady_clock, std::chrono::seconds>;
    void record(std::size_t index, TimePoint now) noexcept;
    void advance(TimePoint now) noexcept;
    Counts total_{}, recent_{};
    std::array<Counts, window_seconds> buckets_{};
    std::optional<Second> last_tick_;
    std::size_t current_bucket_{};
};

struct UserCapacityLimit {
    std::size_t configured{};
    std::optional<std::size_t> saved;
    bool configured_is_ceiling{};
    [[nodiscard]] std::size_t value() const noexcept {
        const auto selected = saved.value_or(configured);
        return configured_is_ceiling ? std::min(selected, configured) : selected;
    }
    friend bool operator==(const UserCapacityLimit&, const UserCapacityLimit&) = default;
};

struct UserCapacity {
    explicit UserCapacity(const Limits& limits) noexcept;
    UserCapacityLimit global;
    std::array<UserCapacityLimit, accounts::role_catalog.size()> by_rank{};
    [[nodiscard]] bool valid() const noexcept;
    friend bool operator==(const UserCapacity&, const UserCapacity&) = default;
};

struct UserCapacityKey {
    std::optional<std::size_t> rank;
    [[nodiscard]] std::string name() const;
    [[nodiscard]] const UserCapacityLimit& limit(const UserCapacity& capacity) const noexcept;
    void set(UserCapacity& capacity, std::optional<std::size_t> value) const noexcept;
    [[nodiscard]] std::size_t parse(std::string_view value) const;
    [[nodiscard]] std::optional<std::size_t> parse_override(std::string_view value) const;
};
[[nodiscard]] std::optional<UserCapacityKey> user_capacity_key(std::string_view name) noexcept;
[[nodiscard]] std::array<UserCapacityKey, 1 + accounts::role_catalog.size()> user_capacity_keys() noexcept;

enum class ShareViolation { below_minimum, above_maximum };

struct ShareRange {
    std::int64_t minimum{}, maximum{};
    [[nodiscard]] bool valid() const noexcept;
    [[nodiscard]] std::optional<ShareViolation> violation(std::int64_t bytes) const noexcept;
    friend bool operator==(const ShareRange&, const ShareRange&) = default;
};

struct ShareLimits {
    ShareRange global;
    std::array<ShareRange, accounts::role_catalog.size()> by_rank{};
    [[nodiscard]] ShareRange effective(accounts::Role role) const noexcept;
    [[nodiscard]] bool valid() const noexcept;
    friend bool operator==(const ShareLimits&, const ShareLimits&) = default;
};

// Keys are relative to the users section, optionally followed by .<role>.
struct ShareSetting {
    std::int64_t ShareRange::* field{};
    std::optional<std::size_t> rank;
    [[nodiscard]] std::string key() const;
    [[nodiscard]] std::int64_t value(const ShareLimits& limits) const noexcept;
    void set(ShareLimits& limits, std::int64_t bytes) const noexcept;
};
[[nodiscard]] std::optional<ShareSetting> share_setting(std::string_view key) noexcept;
[[nodiscard]] std::array<ShareSetting, 2 * (1 + accounts::role_catalog.size())> share_settings() noexcept;
[[nodiscard]] std::int64_t parse_share_size(std::string_view value);
} // namespace dc24h::users
