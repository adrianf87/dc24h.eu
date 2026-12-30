#include "dc24h/security/limits.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace dc24h::security {
namespace {
constexpr auto minute = std::chrono::minutes(1);

Clock::time_point after(Clock::time_point at, Clock::duration duration) noexcept {
    return at > Clock::time_point::max() - duration ? Clock::time_point::max() : at + duration;
}

bool valid_rate(RateLimit limit, std::uint32_t maximum, std::uint32_t min_burst = 1) noexcept {
    return limit.rate > 0 && limit.rate <= maximum && limit.burst >= min_burst && limit.burst <= maximum;
}

bool valid_burst(std::optional<std::uint32_t> burst) noexcept {
    return !burst || (*burst > 0 && *burst <= max_operation_rate);
}

bool valid_prefix(const PrefixLimits& limits) noexcept {
    return limits.connections > 0 && limits.connections <= 65535 &&
        limits.pending > 0 && limits.pending <= 65535 && valid_rate(limits.admissions, max_operation_rate);
}

// Keep capacity for a connection that has no outstanding TLS handshake.
// A one-slot configuration must still be able to negotiate TLS.
std::size_t handshake_capacity(std::size_t capacity) noexcept {
    return capacity > 1 ? capacity - 1 : capacity;
}
}

void validate(const Limits& limits) {
    if (limits.max_connections_per_ip == 0 || limits.max_connections_per_ip > 65535 ||
        limits.max_accepts_per_minute == 0 || limits.max_accepts_per_minute > 100000 ||
        limits.max_frames_per_second == 0 || limits.max_frames_per_second > 100000 ||
        limits.max_invalid_frames == 0 || limits.max_invalid_frames > 65535 ||
        limits.tls_handshake_timeout < std::chrono::seconds(1) ||
        limits.tls_handshake_timeout > std::chrono::hours(1) ||
        limits.partial_frame_timeout < std::chrono::seconds(1) ||
        limits.partial_frame_timeout > std::chrono::hours(1) ||
        limits.discard_timeout < std::chrono::seconds(1) || limits.discard_timeout > std::chrono::hours(1) ||
        limits.login_timeout < std::chrono::seconds(1) || limits.login_timeout > std::chrono::hours(1) ||
        limits.output_timeout < std::chrono::seconds(1) || limits.output_timeout > std::chrono::hours(1) ||
        limits.close_timeout < std::chrono::seconds(1) || limits.close_timeout > std::chrono::hours(1) ||
        limits.max_pending_logins == 0 || limits.max_pending_logins > 65535 ||
        limits.max_pending_per_ip == 0 || limits.max_pending_per_ip > 65535 ||
        limits.max_tls_handshakes == 0 || limits.max_tls_handshakes > 65535 ||
        limits.max_tls_handshakes_per_ip == 0 || limits.max_tls_handshakes_per_ip > 65535 ||
        limits.max_login_bytes == 0 || limits.max_login_bytes > 16 * 1024 * 1024 ||
        limits.max_login_frames == 0 || limits.max_login_frames > 65535 ||
        limits.max_identity_checks_per_minute == 0 || limits.max_identity_checks_per_minute > 100000 ||
        limits.max_identity_checks_per_second == 0 || limits.max_identity_checks_per_second > 100000 ||
        !valid_rate(limits.accept_attempts, max_operation_rate) || !valid_rate(limits.tls_starts, max_operation_rate) ||
        !valid_burst(limits.accept_burst_per_ip) || !valid_burst(limits.frame_burst) ||
        !valid_burst(limits.identity_burst_per_ip) || !valid_burst(limits.identity_burst) ||
        !valid_rate(limits.input_per_connection, max_work_rate, min_input_burst) ||
        !valid_rate(limits.input_per_ip, max_work_rate, min_input_burst) ||
        !valid_rate(limits.parser_work, max_work_rate, parser_work_units(min_input_burst - 1)) ||
        !valid_prefix(limits.ipv6_64) || !valid_prefix(limits.ipv6_48)) {
        throw std::invalid_argument("Invalid security limits");
    }
}

Clock::time_point terminal_deadline(std::optional<Clock::time_point> closing,
                                   std::optional<Clock::time_point> tcp_eof, std::chrono::seconds timeout) noexcept {
    const auto unset = Clock::time_point::max();
    return after(std::min(closing.value_or(unset), tcp_eof.value_or(unset)), timeout);
}

TokenBucket::TokenBucket(RateLimit limits, std::chrono::seconds period) noexcept
    : rate_(limits.rate), scale_(static_cast<std::uint64_t>(std::chrono::nanoseconds(period).count())),
      capacity_(limits.burst * scale_), credit_(capacity_) {}

Clock::time_point TokenBucket::replenished_at(std::uint64_t missing) const noexcept {
    if (rate_ == 0) { return Clock::time_point::max(); }
    const auto ticks = static_cast<std::chrono::nanoseconds::rep>((missing + rate_ - 1) / rate_);
    return after(updated_, std::chrono::ceil<Clock::duration>(std::chrono::nanoseconds(ticks)));
}

void TokenBucket::refill(Clock::time_point now) noexcept {
    if (now <= updated_) { return; }
    if (credit_ == capacity_ || now >= replenished_at(capacity_ - credit_)) {
        credit_ = capacity_;
    } else {
        const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(now - updated_).count();
        credit_ += static_cast<std::uint64_t>(elapsed) * rate_;
    }
    updated_ = now;
}

bool TokenBucket::available(Clock::time_point now, std::size_t cost) noexcept {
    refill(now);
    return cost <= credit_ / scale_;
}

void TokenBucket::consume(std::size_t cost) noexcept {
    credit_ -= cost * scale_;
}

void TokenBucket::refund() noexcept {
    credit_ = std::min(capacity_, credit_ + scale_);
}

bool TokenBucket::admit(Clock::time_point now, std::size_t cost) noexcept {
    if (!available(now, cost)) { return false; }
    consume(cost);
    return true;
}

Clock::time_point TokenBucket::ready_at(Clock::time_point now) noexcept {
    if (available(now)) { return now; }
    return replenished_at(scale_ - credit_);
}

Clock::time_point TokenBucket::full_at() const noexcept {
    return credit_ == capacity_ ? Clock::time_point::min() : replenished_at(capacity_ - credit_);
}

FrameLimiter::FrameLimiter(std::uint32_t max_per_second, std::optional<std::uint32_t> burst) noexcept
    : budget_({max_per_second, burst.value_or(std::min(max_per_second, 1024U))}) {}

void FrameDeadline::observe(Clock::time_point read_at, std::chrono::seconds timeout) noexcept {
    if (partial_ == Clock::time_point::max()) { partial_ = after(read_at, timeout); }
}

void FrameDeadline::decoded(Clock::time_point started, Clock::time_point completed, bool in_progress,
                            bool discarding, std::chrono::seconds discard_timeout) noexcept {
    if (completed >= next()) { return; }
    if (!in_progress) { partial_ = Clock::time_point::max(); }
    if (!discarding) { discard_ = Clock::time_point::max(); }
    else if (discard_ == Clock::time_point::max()) { discard_ = after(started, discard_timeout); }
}

Clock::time_point FrameDeadline::next() const noexcept {
    return std::min(partial_, discard_);
}

PeerLimiter::PeerLimiter(Limits limits, std::size_t connection_capacity, std::size_t history_capacity)
    : limits_(std::move(limits)),
      address_policy_{limits_.max_connections_per_ip, limits_.max_pending_per_ip,
          {limits_.max_accepts_per_minute, limits_.accept_burst_per_ip.value_or(
              std::min(limits_.max_accepts_per_minute, 128U))}},
      history_capacity_(history_capacity),
      handshake_limit_(std::min(limits_.max_tls_handshakes,
          handshake_capacity(std::min(connection_capacity, limits_.max_pending_logins)))),
      handshake_limit_per_ip_(std::min(limits_.max_tls_handshakes_per_ip,
          handshake_capacity(std::min(limits_.max_connections_per_ip, limits_.max_pending_per_ip)))),
      identity_checks_({limits_.max_identity_checks_per_second, limits_.identity_burst.value_or(
          std::min(limits_.max_identity_checks_per_second, 128U))}) {
    validate(limits_);
    if (history_capacity_ == 0 || history_capacity_ > max_tracked_peers) {
        throw std::invalid_argument("Invalid peer history capacity");
    }
}

PeerLimiter::Entry* PeerLimiter::Table::insert(std::string_view key, const PrefixLimits& policy, const Limits& limits) {
    const auto [it, inserted] = entries.try_emplace(std::string(key), Entry{
        {}, TokenBucket(policy.admissions, minute),
        TokenBucket({limits.max_identity_checks_per_minute, limits.identity_burst_per_ip.value_or(
            std::min(limits.max_identity_checks_per_minute, 64U))}, minute),
        TokenBucket(limits.input_per_ip), {}});
    if (!inserted) { throw std::logic_error("Duplicate peer history key"); }
    try {
        it->second.expiry = expirations.emplace(Clock::time_point::max(), it->first);
    } catch (...) {
        entries.erase(it);
        throw;
    }
    return &it->second;
}

void PeerLimiter::Table::erase(Entry& entry) noexcept {
    const auto it = entries.find(entry.expiry->second);
    expirations.erase(entry.expiry);
    entries.erase(it);
}

void PeerLimiter::Table::schedule(Entry& entry, Clock::time_point when) noexcept {
    if (entry.expiry->first == when) { return; }
    auto node = expirations.extract(entry.expiry);
    node.key() = when;
    entry.expiry = expirations.insert(std::move(node));
}

void PeerLimiter::Table::release(Entry& entry) noexcept {
    if (--entry.slots.active != 0) { return; }
    const auto full = std::max({entry.admissions.full_at(), entry.identity.full_at(), entry.input.full_at()});
    if (full == Clock::time_point::min()) { erase(entry); }
    else { schedule(entry, full); }
}

void PeerLimiter::Table::prune(Clock::time_point now) noexcept {
    // Limit expiry work per call. Live entries sit at the sentinel deadline.
    for (int batch = 0; batch < 32 && !expirations.empty(); ++batch) {
        const auto oldest = expirations.begin();
        if (oldest->first == Clock::time_point::max() || oldest->first > now) { break; }
        const auto entry = entries.find(oldest->second);
        expirations.erase(oldest);
        entries.erase(entry);
    }
}

void PeerLimiter::expire_history(Clock::time_point now) noexcept {
    addresses_.prune(now);
    subnets_.prune(now);
    networks_.prune(now);
}

PeerLimiter::Admission PeerLimiter::admit(std::string_view peer, Clock::time_point now, bool tls_handshake,
                                         std::string_view ipv6_prefix) {
    return admit_with_details(peer, now, tls_handshake, ipv6_prefix).status;
}

PeerLimiter::AdmissionResult PeerLimiter::admit_with_details(std::string_view peer, Clock::time_point now,
                                                            bool tls_handshake, std::string_view ipv6_prefix) {
    expire_history(now);
    if (peer.empty() || peer.size() > max_peer_key_bytes || (!ipv6_prefix.empty() && ipv6_prefix.size() != 8)) {
        return {Admission::quota};
    }
    if (pending_ >= limits_.max_pending_logins) { return {Admission::quota, true}; }
    if (tls_handshake && tls_handshakes_ >= handshake_limit_) { return {Admission::tls_handshake_limit, true}; }

    const std::array keys{peer, ipv6_prefix, ipv6_prefix.substr(0, 6)};
    const std::array tables{&addresses_, &subnets_, &networks_};
    const std::array policies{&address_policy_, &limits_.ipv6_64, &limits_.ipv6_48};
    const std::size_t levels = ipv6_prefix.empty() ? 1 : (limits_.limit_ipv6_48 ? 3 : 2);
    std::array<Entry*, 3> entries{};
    std::array<bool, 3> inserted{};
    for (std::size_t i = 0; i < levels; ++i) {
        const auto found = tables[i]->entries.find(keys[i]);
        if (found == tables[i]->entries.end()) {
            if (tables[i]->entries.size() >= history_capacity_) { return {Admission::history_full}; }
            continue;
        }
        auto& entry = found->second;
        if (i == 0 && tls_handshake && entry.slots.tls_handshakes >= handshake_limit_per_ip_) {
            return {Admission::tls_handshake_limit};
        }
        if (entry.slots.active >= policies[i]->connections || entry.slots.pending >= policies[i]->pending ||
            !entry.admissions.available(now)) {
            return {Admission::quota};
        }
        entries[i] = &entry;
    }
    if (entries[0] && entries[0]->slots.active != 0 &&
        entries[0]->slots.prefixes != std::array{entries[1], entries[2]}) {
        return {Admission::quota};
    }

    // Acquire every entry before charging any of them. A failed allocation
    // returns fresh entries and preserves the quotas and slots at each level.
    try {
        for (std::size_t i = 0; i < levels; ++i) {
            if (entries[i]) { continue; }
            entries[i] = tables[i]->insert(keys[i], *policies[i], limits_);
            inserted[i] = true;
        }
    } catch (...) {
        for (std::size_t i = 0; i < levels; ++i) {
            if (inserted[i]) { tables[i]->erase(*entries[i]); }
        }
        throw;
    }
    for (std::size_t i = 0; i < levels; ++i) {
        auto& entry = *entries[i];
        if (entry.slots.active++ == 0) { tables[i]->schedule(entry, Clock::time_point::max()); }
        ++entry.slots.pending;
        (void)entry.admissions.admit(now);
    }
    auto& slots = entries[0]->slots;
    slots.prefixes = {entries[1], entries[2]};
    ++pending_;
    if (tls_handshake) {
        ++slots.tls_handshakes;
        ++tls_handshakes_;
    }
    return {Admission::accepted};
}

PeerLimiter::Entry* PeerLimiter::find_peer(std::string_view peer) noexcept {
    const auto found = addresses_.entries.find(peer);
    return found == addresses_.entries.end() ? nullptr : &found->second;
}

void PeerLimiter::complete_login(Entry& entry) noexcept {
    if (entry.slots.pending == 0) { return; }
    --entry.slots.pending;
    --pending_;
    for (auto* prefix : entry.slots.prefixes) {
        if (prefix) { --prefix->slots.pending; }
    }
}

void PeerLimiter::release(Entry& entry, bool negotiating) noexcept {
    if (negotiating) { complete_login(entry); }
    const auto [subnet, network] = entry.slots.prefixes;
    if (entry.slots.active == 1) { entry.slots.prefixes = {}; }
    if (subnet) { subnets_.release(*subnet); }
    if (network) { networks_.release(*network); }
    addresses_.release(entry);
}

void PeerLimiter::release(const std::string& peer, bool negotiating) noexcept {
    if (auto* entry = find_peer(peer); entry && entry->slots.active != 0) { release(*entry, negotiating); }
}

void PeerLimiter::cancel_admission(const std::string& peer, bool tls_handshake) noexcept {
    auto* entry = find_peer(peer);
    if (!entry || entry->slots.active == 0) { return; }
    if (tls_handshake) { release_tls_handshake(peer); }
    entry->admissions.refund();
    for (auto* prefix : entry->slots.prefixes) {
        if (prefix) { prefix->admissions.refund(); }
    }
    release(*entry, true);
}

void PeerLimiter::release_tls_handshake(const std::string& peer) noexcept {
    if (auto* entry = find_peer(peer); entry && entry->slots.tls_handshakes != 0) {
        --entry->slots.tls_handshakes;
        --tls_handshakes_;
    }
}

void PeerLimiter::complete_login(const std::string& peer) noexcept {
    if (auto* entry = find_peer(peer)) { complete_login(*entry); }
}

bool PeerLimiter::identity_check(const std::string& peer, Clock::time_point now) noexcept {
    auto* entry = find_peer(peer);
    if (!entry || entry->slots.pending == 0 || !entry->identity.available(now) ||
        !identity_checks_.admit(now)) {
        return false;
    }
    entry->identity.consume();
    return true;
}

bool PeerLimiter::admit_bytes(const std::string& peer, std::size_t bytes, Clock::time_point now) noexcept {
    auto* entry = find_peer(peer);
    return entry && entry->slots.active != 0 && entry->input.admit(now, bytes);
}

bool NegotiationBudget::admit_bytes(std::size_t bytes) noexcept {
    if (failed_ || bytes > max_bytes_ - bytes_) { failed_ = true; return false; }
    bytes_ += bytes;
    return true;
}
bool NegotiationBudget::admit_frame() noexcept {
    if (failed_ || frames_ >= max_frames_) { failed_ = true; return false; }
    ++frames_;
    return true;
}

} // namespace dc24h::security
