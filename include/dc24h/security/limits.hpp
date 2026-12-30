#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>

namespace dc24h::security {

// Local resource limits, not an ADC wire-protocol specification.
using Clock = std::chrono::steady_clock;
inline constexpr std::size_t max_tracked_peers = 65536;
inline constexpr std::size_t max_peer_key_bytes = 48;
inline constexpr std::uint32_t max_operation_rate = 100000;
inline constexpr std::uint32_t max_work_rate = 64 * 1024 * 1024;
inline constexpr std::uint32_t min_input_burst = 16385; // Maximum ADC frame including LF.

struct RateLimit {
    std::uint32_t rate;
    std::uint32_t burst;
};

struct PrefixLimits {
    std::size_t connections;
    std::size_t pending;
    RateLimit admissions; // Per minute.
};

struct TransportStatistics {
    std::uint64_t tracked_ips{}, tracked_ipv6_64{}, tracked_ipv6_48{};
    std::uint64_t history_rejected{}, accept_rate_pauses{}, tls_rate_rejected{};
    std::uint64_t input_rate_closed{}, parser_work_closed{};
};

struct Limits {
    std::size_t max_connections_per_ip{128};
    std::uint32_t max_accepts_per_minute{256};
    std::uint32_t max_frames_per_second{1024};
    std::uint32_t max_invalid_frames{512};
    std::chrono::seconds tls_handshake_timeout{10};
    std::chrono::seconds partial_frame_timeout{10};
    std::chrono::seconds login_timeout{30};
    std::chrono::seconds output_timeout{10};
    std::chrono::seconds close_timeout{2};
    std::size_t max_pending_logins{256};
    std::size_t max_pending_per_ip{64};
    std::size_t max_login_bytes{65536};
    std::uint32_t max_login_frames{64};
    std::uint32_t max_identity_checks_per_minute{64};
    std::uint32_t max_identity_checks_per_second{128};
    std::chrono::seconds discard_timeout{5};
    std::size_t max_tls_handshakes{128};
    std::size_t max_tls_handshakes_per_ip{16};
    RateLimit accept_attempts{512, 128};
    RateLimit tls_starts{128, 32};
    std::optional<std::uint32_t> accept_burst_per_ip;
    std::optional<std::uint32_t> frame_burst;
    std::optional<std::uint32_t> identity_burst_per_ip;
    std::optional<std::uint32_t> identity_burst;
    RateLimit input_per_connection{1024 * 1024, 256 * 1024};
    RateLimit input_per_ip{4 * 1024 * 1024, 1024 * 1024};
    RateLimit parser_work{16 * 1024 * 1024, 1024 * 1024};
    PrefixLimits ipv6_64{512, 128, {1024, 256}};
    bool limit_ipv6_48{false};
    PrefixLimits ipv6_48{2048, 192, {4096, 512}};
};

// Reject zero and unreasonably large values. The caller must also verify
// global limits such as Network::max_connections.
void validate(const Limits& limits);

// The first close signal starts the deadline, whether it came from the peer's
// TCP FIN or from the hub. The deadline is unarmed until either signal occurs.
[[nodiscard]] Clock::time_point terminal_deadline(std::optional<Clock::time_point> closing,
    std::optional<Clock::time_point> tcp_eof, std::chrono::seconds timeout) noexcept;

// Fixed-point token credit. The period is one second or one minute, and the
// caller supplies validated positive settings.
class TokenBucket final {
public:
    explicit TokenBucket(RateLimit limits, std::chrono::seconds period = std::chrono::seconds(1)) noexcept;
    [[nodiscard]] bool available(Clock::time_point now, std::size_t cost = 1) noexcept;
    [[nodiscard]] bool admit(Clock::time_point now, std::size_t cost = 1) noexcept;
    [[nodiscard]] Clock::time_point ready_at(Clock::time_point now) noexcept;
    [[nodiscard]] Clock::time_point full_at() const noexcept;

private:
    friend class PeerLimiter;
    void refill(Clock::time_point now) noexcept;
    void consume(std::size_t cost = 1) noexcept;
    void refund() noexcept;
    [[nodiscard]] Clock::time_point replenished_at(std::uint64_t missing) const noexcept;

    std::uint32_t rate_;
    std::uint64_t scale_, capacity_, credit_;
    Clock::time_point updated_{Clock::time_point::min()};
};

// Each decoding attempt pays fixed work plus a conservative cost per byte.
// The byte charge covers Unicode validation/normalization and token allocation.
[[nodiscard]] constexpr std::uint32_t parser_work_units(std::uint32_t body_bytes) noexcept {
    return 64 + 4 * body_bytes;
}

class FrameDeadline final {
public:
    void observe(Clock::time_point read_at, std::chrono::seconds timeout) noexcept;
    // Keep an expired deadline available for the reactor to enforce before it
    // dispatches the result, even if the decoder already consumed the LF.
    void decoded(Clock::time_point started, Clock::time_point completed, bool in_progress,
                 bool discarding, std::chrono::seconds discard_timeout) noexcept;
    [[nodiscard]] Clock::time_point next() const noexcept;

private:
    Clock::time_point partial_{Clock::time_point::max()};
    Clock::time_point discard_{Clock::time_point::max()};
};

// One instance per network event loop. Caller supplies canonical, bounded IP keys.
// Successful admissions consume per-source admission credit. The optional
// prefix key holds the first eight network-order bytes of a native IPv6 address.
// Complete pending ownership at actual readiness and
// release exactly once with that connection's negotiating flag on cleanup.
class PeerLimiter final {
public:
    enum class Admission { accepted, quota, tls_handshake_limit, history_full };
    struct AdmissionResult {
        Admission status;
        // A shared pending-login or TLS handshake limit rejected the reservation.
        bool shared_limit{};
    };

    explicit PeerLimiter(Limits limits, std::size_t connection_capacity = 65535,
                         std::size_t history_capacity = max_tracked_peers);
    PeerLimiter(const PeerLimiter&) = delete;
    PeerLimiter& operator=(const PeerLimiter&) = delete;
    [[nodiscard]] bool admit(std::string_view peer, Clock::time_point now) {
        return admit(peer, now, false) == Admission::accepted;
    }
    [[nodiscard]] Admission admit(std::string_view peer, Clock::time_point now, bool tls_handshake,
                                  std::string_view ipv6_prefix = {});
    [[nodiscard]] AdmissionResult admit_with_details(std::string_view peer, Clock::time_point now,
                                                     bool tls_handshake, std::string_view ipv6_prefix = {});
    // Cancel a reservation before transport/session admission commits, on the
    // owner thread and before any other operation on this peer.
    void cancel_admission(const std::string& peer, bool tls_handshake = false) noexcept;
    void release(const std::string& peer, bool negotiating = true) noexcept;
    // Exactly once when TLS completes or an admitted handshake is abandoned.
    void release_tls_handshake(const std::string& peer) noexcept;
    // Exactly once at completed own-INF delivery, not merely valid identity.
    void complete_login(const std::string& peer) noexcept;
    // Shared per-IP minute and hub second budgets. Charge before an initial
    // INF may reach the verifier; rejected checks never allocate map entries.
    [[nodiscard]] bool identity_check(const std::string& peer, Clock::time_point now) noexcept;
    [[nodiscard]] bool admit_bytes(const std::string& peer, std::size_t bytes, Clock::time_point now) noexcept;
    void expire_history(Clock::time_point now) noexcept;
    [[nodiscard]] std::size_t tracked_peers() const noexcept { return addresses_.entries.size(); }
    [[nodiscard]] std::size_t tracked_ipv6_64() const noexcept { return subnets_.entries.size(); }
    [[nodiscard]] std::size_t tracked_ipv6_48() const noexcept { return networks_.entries.size(); }
    [[nodiscard]] std::size_t pending_logins() const noexcept { return pending_; }
    [[nodiscard]] std::size_t pending_login_limit() const noexcept { return limits_.max_pending_logins; }
    [[nodiscard]] std::size_t tls_handshakes() const noexcept { return tls_handshakes_; }
    [[nodiscard]] std::size_t tls_handshake_limit() const noexcept { return handshake_limit_; }

private:
    using Expirations = std::multimap<Clock::time_point, std::string_view>;
    struct Entry {
        struct Slots {
            std::size_t active{}, pending{}, tls_handshakes{};
            std::array<Entry*, 2> prefixes{};
        } slots;
        TokenBucket admissions, identity, input;
        Expirations::iterator expiry;
    };
    struct Table {
        std::map<std::string, Entry, std::less<>> entries;
        Expirations expirations;
        Entry* insert(std::string_view key, const PrefixLimits& policy, const Limits& limits);
        void erase(Entry& entry) noexcept;
        void schedule(Entry& entry, Clock::time_point when) noexcept;
        void release(Entry& entry) noexcept;
        void prune(Clock::time_point now) noexcept;
    };
    void complete_login(Entry& entry) noexcept;
    void release(Entry& entry, bool negotiating) noexcept;
    [[nodiscard]] Entry* find_peer(std::string_view peer) noexcept;

    const Limits limits_;
    const PrefixLimits address_policy_;
    const std::size_t history_capacity_;
    std::size_t handshake_limit_;
    std::size_t handshake_limit_per_ip_;
    Table addresses_, subnets_, networks_;
    std::size_t pending_{0};
    std::size_t tls_handshakes_{0};
    TokenBucket identity_checks_;
};

// One instance per connection. Invalid frames and keepalives also cost a token.
class FrameLimiter final {
public:
    explicit FrameLimiter(std::uint32_t max_per_second, std::optional<std::uint32_t> burst = {}) noexcept;
    [[nodiscard]] bool admit(Clock::time_point now) noexcept { return budget_.admit(now); }
private:
    TokenBucket budget_;
};

// Per-connection cumulative plaintext input through complete login, including
// LF, invalid/discarded bytes and keepalives. No window/reset/clock: a failed
// negotiation stays failed. The owner stops charging after readiness/closure.
class NegotiationBudget final {
public:
    NegotiationBudget(std::size_t bytes, std::uint32_t frames) noexcept : max_bytes_(bytes), max_frames_(frames) {}
    [[nodiscard]] bool admit_bytes(std::size_t bytes) noexcept;
    [[nodiscard]] bool admit_frame() noexcept;
    [[nodiscard]] bool failed() const noexcept { return failed_; }
    [[nodiscard]] std::size_t bytes() const noexcept { return bytes_; }
    [[nodiscard]] std::uint32_t frames() const noexcept { return frames_; }
private:
    std::size_t max_bytes_;
    std::uint32_t max_frames_;
    std::size_t bytes_{0};
    std::uint32_t frames_{0};
    bool failed_{false};
};

} // namespace dc24h::security
