#pragma once

#include "dc24h/accounts/account.hpp"

#include <algorithm>
#include <array>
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
    friend bool operator==(const CapacityUsage&, const CapacityUsage&) = default;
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
