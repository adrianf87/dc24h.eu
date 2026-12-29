#include "dc24h/users/limits.hpp"
#include "dc24h/security/roles.hpp"

#include <algorithm>
#include <charconv>
#include <limits>
#include <stdexcept>

namespace dc24h::users {
namespace {
std::string_view trim_spaces(std::string_view value) noexcept {
    const auto first = value.find_first_not_of(' ');
    if (first == std::string_view::npos) { return {}; }
    return value.substr(first, value.find_last_not_of(' ') - first + 1);
}
} // namespace

void validate(const Limits& limits) {
    if (limits.max_sessions==0 || limits.max_sessions>Limits::max_capacity ||
        limits.max_users==0 || limits.max_users>Limits::max_capacity ||
        std::ranges::any_of(limits.max_users_by_rank, [](auto maximum) { return maximum > Limits::max_capacity; })) {
        throw std::invalid_argument("Invalid user/session limits");
    }
}
Limits Limits::bounded_by(std::size_t max_connections) const {
    validate(*this);
    if (max_connections==0 || max_connections>max_capacity) {
        throw std::invalid_argument("Invalid user/session limits");
    }
    const auto sessions=std::min(max_sessions,max_connections);
    return {sessions,std::min(max_users,sessions),max_users_by_rank};
}

UserCapacity::UserCapacity(const Limits& limits) noexcept : global{limits.max_users, {}} {
    for (std::size_t rank = 0; rank < by_rank.size(); ++rank) {
        by_rank[rank].configured = limits.max_users_by_rank[rank];
    }
}

bool UserCapacity::valid() const noexcept {
    const auto valid_limit = [](const UserCapacityLimit& limit) {
        return limit.configured <= Limits::max_capacity && limit.saved.value_or(0) <= Limits::max_capacity;
    };
    return global.configured > 0 && global.saved.value_or(global.configured) > 0 && valid_limit(global) &&
        std::ranges::all_of(by_rank, valid_limit);
}

std::string UserCapacityKey::name() const {
    return rank ? "max_users_" + std::to_string(*rank) : "max_users";
}

const UserCapacityLimit& UserCapacityKey::limit(const UserCapacity& capacity) const noexcept {
    return rank ? capacity.by_rank[*rank] : capacity.global;
}

void UserCapacityKey::set(UserCapacity& capacity, std::optional<std::size_t> value) const noexcept {
    auto& limit = rank ? capacity.by_rank[*rank] : capacity.global;
    limit.saved = value;
}

std::size_t UserCapacityKey::parse(std::string_view value) const {
    value = trim_spaces(value);
    if (value.empty()) { throw std::invalid_argument("Missing user limit"); }
    std::size_t count{};
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), count);
    if (error != std::errc{} || end != value.data() + value.size() || count > Limits::max_capacity || (count == 0 && !rank)) {
        throw std::invalid_argument("Invalid user limit");
    }
    return count;
}

std::optional<std::size_t> UserCapacityKey::parse_override(std::string_view value) const {
    if (trim_spaces(value) == "default") { return std::nullopt; }
    return parse(value);
}

std::optional<UserCapacityKey> user_capacity_key(std::string_view name) noexcept {
    if (name == "max_users") { return UserCapacityKey{}; }
    constexpr std::string_view prefix = "max_users_";
    if (!name.starts_with(prefix) || name.size() != prefix.size() + 1 || name.back() < '0') { return {}; }
    const auto rank = static_cast<std::size_t>(name.back() - '0');
    if (rank >= accounts::role_catalog.size()) { return {}; }
    return UserCapacityKey{rank};
}

std::array<UserCapacityKey, 1 + accounts::role_catalog.size()> user_capacity_keys() noexcept {
    std::array<UserCapacityKey, 1 + accounts::role_catalog.size()> keys{};
    for (std::size_t rank = 0; rank < accounts::role_catalog.size(); ++rank) { keys[rank + 1] = {rank}; }
    return keys;
}

bool ShareRange::valid() const noexcept {
    return minimum >= 0 && maximum >= 0 && (maximum == 0 || minimum <= maximum);
}

std::optional<ShareViolation> ShareRange::violation(std::int64_t bytes) const noexcept {
    if (bytes < minimum) { return ShareViolation::below_minimum; }
    if (maximum != 0 && bytes > maximum) { return ShareViolation::above_maximum; }
    return {};
}

ShareRange ShareLimits::effective(accounts::Role role) const noexcept {
    const auto rank = security::role_rank(role);
    if (!rank) { return global; }
    const auto& limits = by_rank[*rank];
    const auto maximum = global.maximum == 0 || limits.maximum == 0 ?
        std::max(global.maximum, limits.maximum) : std::min(global.maximum, limits.maximum);
    return {std::max(global.minimum, limits.minimum), maximum};
}

bool ShareLimits::valid() const noexcept {
    return global.valid() && std::ranges::all_of(by_rank, &ShareRange::valid) &&
        std::ranges::all_of(accounts::role_catalog, [&](auto role) { return effective(role).valid(); });
}

std::string ShareSetting::key() const {
    std::string result = field == &ShareRange::minimum ? "min_share" : "max_share";
    if (rank) { result.append(".").append(accounts::role_key(accounts::role_catalog[*rank])); }
    return result;
}

std::int64_t ShareSetting::value(const ShareLimits& limits) const noexcept {
    const auto& range = rank ? limits.by_rank[*rank] : limits.global;
    return range.*field;
}

void ShareSetting::set(ShareLimits& limits, std::int64_t bytes) const noexcept {
    auto& range = rank ? limits.by_rank[*rank] : limits.global;
    range.*field = bytes;
}

std::optional<ShareSetting> share_setting(std::string_view key) noexcept {
    const auto dot = key.find('.');
    const auto bound = key.substr(0, dot);
    auto field = bound == "min_share" ? &ShareRange::minimum : bound == "max_share" ? &ShareRange::maximum : nullptr;
    if (!field) { return {}; }
    if (dot == std::string_view::npos) { return ShareSetting{field, {}}; }
    const auto role = accounts::parse_role(key.substr(dot + 1));
    if (!role) { return {}; }
    const auto rank = security::role_rank(*role);
    if (!rank) { return {}; }
    return ShareSetting{field, rank};
}

std::array<ShareSetting, 2 * (1 + accounts::role_catalog.size())> share_settings() noexcept {
    std::array<ShareSetting, 2 * (1 + accounts::role_catalog.size())> settings{};
    settings[0] = {&ShareRange::minimum, {}};
    settings[1] = {&ShareRange::maximum, {}};
    for (std::size_t rank = 0; rank < accounts::role_catalog.size(); ++rank) {
        settings[2 * (rank + 1)] = {&ShareRange::minimum, rank};
        settings[2 * (rank + 1) + 1] = {&ShareRange::maximum, rank};
    }
    return settings;
}

std::int64_t parse_share_size(std::string_view value) {
    value = trim_spaces(value);
    if (value.empty() || value.front() < '0' || value.front() > '9') {
        throw std::invalid_argument("Invalid share size");
    }
    std::int64_t bytes{};
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), bytes);
    if (error != std::errc{}) { throw std::invalid_argument("Invalid share size"); }
    auto suffix = value.substr(static_cast<std::size_t>(end - value.data()));
    const auto first = suffix.find_first_not_of(' ');
    if (first == std::string_view::npos) { return bytes; }
    suffix.remove_prefix(first);
    constexpr std::array<std::string_view, 7> units{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"};
    const auto unit = std::ranges::find(units, suffix);
    if (unit == units.end()) { throw std::invalid_argument("Invalid share size unit"); }
    const auto multiplier = std::int64_t{1} << (10 * (unit - units.begin()));
    if (bytes > std::numeric_limits<std::int64_t>::max() / multiplier) {
        throw std::invalid_argument("Share size is out of range");
    }
    return bytes * multiplier;
}
} // namespace dc24h::users
