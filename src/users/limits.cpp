#include "dc24h/users/limits.hpp"
#include "dc24h/security/roles.hpp"

#include <algorithm>
#include <charconv>
#include <limits>
#include <stdexcept>

namespace dc24h::users {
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
    return ShareSetting{field, security::role_rank(*role)};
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
    const auto start = value.find_first_not_of(' ');
    if (start != std::string_view::npos) { value = value.substr(start, value.find_last_not_of(' ') - start + 1); }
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
