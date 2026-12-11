#include "dc24h/security/limits.hpp"

#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
void require(bool condition, const char* explanation) {
    if (!condition) { throw std::runtime_error(explanation); }
}
void check_validation() {
    using dc24h::security::Limits;
    using dc24h::security::validate;
    validate({});
    auto test = [](auto edit) {
        Limits limits;
        edit(limits);
        bool rejected = false;
        try { validate(limits); } catch (const std::invalid_argument&) { rejected = true; }
        require(rejected, "Invalid security setting was accepted");
    };
    Limits upper;
    upper.max_connections_per_ip = 65535;
    upper.max_accepts_per_minute = 100000;
    upper.max_frames_per_second = 100000;
    upper.max_invalid_frames = 65535;
    upper.tls_handshake_timeout = std::chrono::seconds(3600);
    upper.partial_frame_timeout = std::chrono::seconds(3600);
    upper.discard_timeout = std::chrono::seconds(3600);
    upper.login_timeout = std::chrono::seconds(3600);
    upper.output_timeout = std::chrono::seconds(3600);
    upper.close_timeout = std::chrono::seconds(3600);
    upper.max_pending_logins = 65535;
    upper.max_pending_per_ip = 65535;
    upper.max_login_bytes = 16777216;
    upper.max_login_frames = 65535;
    upper.max_identity_checks_per_minute = 100000;
    upper.max_identity_checks_per_second = 100000;
    validate(upper);
    test([](Limits& l) { l.max_pending_logins = 0; });
    test([](Limits& l) { l.max_pending_logins = 65536; });
    test([](Limits& l) { l.max_pending_per_ip = 0; });
    test([](Limits& l) { l.max_pending_per_ip = 65536; });
    test([](Limits& l) { l.max_login_bytes = 0; });
    test([](Limits& l) { l.max_login_bytes = 16777217; });
    test([](Limits& l) { l.max_login_frames = 0; });
    test([](Limits& l) { l.max_login_frames = 65536; });
    test([](Limits& l) { l.max_identity_checks_per_minute = 0; });
    test([](Limits& l) { l.max_identity_checks_per_minute = 100001; });
    test([](Limits& l) { l.max_identity_checks_per_second = 0; });
    test([](Limits& l) { l.max_identity_checks_per_second = 100001; });
    test([](Limits& l) { l.max_connections_per_ip = 65536; });
    test([](Limits& l) { l.max_accepts_per_minute = 100001; });
    test([](Limits& l) { l.max_frames_per_second = 100001; });
    test([](Limits& l) { l.max_invalid_frames = 65536; });
    test([](Limits& l) { l.tls_handshake_timeout = std::chrono::seconds(3601); });
    test([](Limits& l) { l.partial_frame_timeout = std::chrono::seconds(3601); });
    test([](Limits& l) { l.discard_timeout = std::chrono::seconds(3601); });
    test([](Limits& l) { l.max_connections_per_ip = 0; });
    test([](Limits& l) { l.max_accepts_per_minute = 0; });
    test([](Limits& l) { l.max_frames_per_second = 0; });
    test([](Limits& l) { l.max_invalid_frames = 0; });
    test([](Limits& l) { l.tls_handshake_timeout = std::chrono::seconds(0); });
    test([](Limits& l) { l.partial_frame_timeout = std::chrono::seconds(0); });
    test([](Limits& l) { l.discard_timeout = std::chrono::seconds(0); });
    test([](Limits& l) { l.login_timeout = std::chrono::seconds(0); });
    test([](Limits& l) { l.output_timeout = std::chrono::seconds(0); });
    test([](Limits& l) { l.close_timeout = std::chrono::seconds(0); });
    test([](Limits& l) { l.close_timeout = std::chrono::seconds(3601); });
    test([](Limits& l) { l.login_timeout = std::chrono::seconds(3601); });
    test([](Limits& l) { l.output_timeout = std::chrono::seconds(3601); });
    test([](Limits& l) { l.accept_attempts.rate = 0; });
    test([](Limits& l) { l.tls_starts.burst = 100001; });
    test([](Limits& l) { l.frame_burst = 0; });
    test([](Limits& l) { l.input_per_connection.burst = 16384; });
    test([](Limits& l) { l.input_per_ip.rate = dc24h::security::max_work_rate + 1; });
    test([](Limits& l) { l.parser_work.burst = dc24h::security::parser_work_units(16384) - 1; });
    test([](Limits& l) { l.ipv6_64.pending = 0; });
    test([](Limits& l) { l.ipv6_48.admissions.burst = 0; });
}
void check_peers() {
    using namespace std::chrono_literals;
    dc24h::security::Limits limits;
    limits.max_connections_per_ip = 1;
    limits.max_accepts_per_minute = 2;
    dc24h::security::PeerLimiter limiter(limits);
    const dc24h::security::Clock::time_point start{};
    require(limiter.admit("127.0.0.1", start), "First peer was rejected");
    require(!limiter.admit("127.0.0.1", start), "Per-IP concurrent quota was bypassed");
    require(limiter.admit("::1", start), "Other IP was incorrectly limited");
    limiter.release("127.0.0.1");
    require(limiter.admit("127.0.0.1", start), "Released IP slot cannot be reused");
    limiter.release("127.0.0.1");
    require(!limiter.admit("127.0.0.1", start), "Per-minute quota was bypassed");
    require(!limiter.admit("127.0.0.1", start + 29999ms), "Admission token refilled early");
    require(limiter.admit("127.0.0.1", start + 30s), "Admission token did not refill");
    require(!limiter.admit("127.0.0.1", start + 30s), "Admission bucket refilled all at once");
    limiter.release("127.0.0.1");
    limiter.release("::1");
    require(limiter.admit("192.0.2.1", start + 70s), "Pruning left broken limiter state");
    require(limiter.tracked_peers() <= 3, "Unexpected peer map growth");
}
void bounded_map_and_pruning() {
    using namespace std::chrono_literals;
    using namespace dc24h::security;
    using Admission = PeerLimiter::Admission;
    PeerLimiter limiter({});
    const Clock::time_point start{};
    require(!limiter.admit("", start), "empty identity admitted");
    require(!limiter.admit(std::string(dc24h::security::max_peer_key_bytes + 1, 'x'), start),
            "unbounded identity admitted");
    require(limiter.tracked_peers() == 0, "invalid identities consumed state");
    for (std::size_t i = 0; i < max_tracked_peers; ++i) {
        const auto key = "4:192.0." + std::to_string(i / 256) + "." + std::to_string(i % 256);
        require(limiter.admit(key, start), "map rejected before its cap");
        if (i != 0) { limiter.release(key); }
    }
    require(limiter.tracked_peers() == max_tracked_peers, "map cap mismatch");
    require(limiter.admit("4:198.51.100.1", start + 234ms, false) == Admission::history_full,
            "map discarded unrefilled admission history");
    require(limiter.admit("4:198.51.100.1", start + 235ms), "expired entries did not free capacity promptly");
    require(limiter.tracked_peers() < max_tracked_peers && limiter.tracked_peers() >= max_tracked_peers - 64,
            "expiry did not bound its work per admission");
    require(limiter.admit_bytes("4:192.0.0.0", 1, start + 235ms), "active peer was expired");

    Limits limits;
    limits.max_accepts_per_minute = 1;
    limits.max_identity_checks_per_minute = 1;
    PeerLimiter small(limits, 4, 2);
    require(small.admit("4:A", start) && small.identity_check("4:A", start + 50s), "fixture admission");
    small.release("4:A");
    require(small.admit("4:B", start + 50s), "fixture admission");
    small.release("4:B");
    require(!small.admit("4:C", start + 60s), "removed newer identity debt");
    require(small.admit("4:C", start + 110s), "saturated history did not recover");
    small.cancel_admission("4:C");
    require(small.tracked_peers() == 0, "rolled-back admission left history");
}

void check_ipv6_prefixes() {
    using namespace std::chrono_literals;
    using namespace dc24h::security;
    using Admission = PeerLimiter::Admission;
    const Clock::time_point start{};
    const auto subnet = std::string_view("\x20\x01\x0d\xb8\0\x01\0\0", 8);
    const auto sibling = std::string_view("\x20\x01\x0d\xb8\0\x01\0\x01", 8);
    const auto other = std::string_view("\x20\x01\x0d\xb8\0\x02\0\0", 8);
    Limits limits;
    limits.limit_ipv6_48 = true;
    limits.ipv6_64 = {2, 1, {60, 2}};
    limits.ipv6_48 = {3, 2, {60, 3}};
    PeerLimiter peers(limits);
    require(peers.admit("6:2001:db8:1::1", start, false, subnet) == Admission::accepted, "first IPv6 peer");
    require(peers.admit("6:2001:db8:1::2", start, false, subnet) == Admission::quota, "/64 pending quota");
    require(peers.admit("6:2001:db8:1:1::1", start, false, sibling) == Admission::accepted, "sibling /64");
    peers.complete_login("6:2001:db8:1::1");
    require(peers.admit("6:2001:db8:1::2", start, false, subnet) == Admission::accepted, "/64 login slot leaked");
    require(peers.admit("6:2001:db8:1:1::2", start, false, sibling) == Admission::quota, "/48 quota");
    require(peers.admit("6:2001:db8:2::1", start, false, other) == Admission::accepted, "unrelated /48 blocked");
    require(peers.admit("4:192.0.2.1", start), "IPv4 incorrectly counted against an IPv6 prefix");
    require(peers.tracked_peers() == 5 && peers.tracked_ipv6_64() == 3 && peers.tracked_ipv6_48() == 2,
            "rejected addresses consumed history");
    peers.cancel_admission("6:2001:db8:1::2");
    require(peers.admit("6:2001:db8:1::2", start, false, subnet) == Admission::accepted, "rollback lost /64 or /48 credit");
    peers.release("6:2001:db8:1::2");
    peers.release("6:2001:db8:1:1::1");
    require(peers.admit("6:2001:db8:1::3", start + 999ms, false, subnet) == Admission::quota, "release reset prefix credit");
    require(peers.admit("6:2001:db8:1::3", start + 1s, false, subnet) == Admission::accepted, "prefix did not refill");
    peers.complete_login("6:2001:db8:1::3");
    require(peers.admit("6:2001:db8:1::4", start + 2s, false, subnet) == Admission::quota, "/64 live slot lost");
}

void check_input_budget() {
    using namespace std::chrono_literals;
    using namespace dc24h::security;
    const Clock::time_point start{};
    Limits limits;
    limits.input_per_ip = {16385, 16385};
    PeerLimiter peers(limits);
    require(peers.admit("4:A", start) && peers.admit("4:A", start), "shared input fixture");
    require(peers.admit_bytes("4:A", 8192, start) && peers.admit_bytes("4:A", 8193, start), "exact combined byte budget");
    require(!peers.admit_bytes("4:A", 1, start), "parallel connections did not share byte credit");
    peers.release("4:A");
    peers.release("4:A");
    require(peers.admit("4:A", start) && !peers.admit_bytes("4:A", 1, start), "reconnect refilled byte credit");
    require(peers.admit_bytes("4:A", 16385, start + 1s), "byte credit did not refill");
    require(peers.admit("4:B", start + 1s) && peers.admit_bytes("4:B", 16385, start + 1s), "unrelated IP lost byte credit");
}

void check_frames() {
    using namespace std::chrono_literals;
    const dc24h::security::Clock::time_point start{};
    dc24h::security::FrameLimiter limiter(2);
    require(limiter.admit(start), "First frame rejected");
    require(limiter.admit(start + 100ms), "Second frame rejected");
    require(!limiter.admit(start + 200ms), "Frame flood was not rejected");
    require(!limiter.admit(start + 499ms), "Frame bucket refilled early");
    require(limiter.admit(start + 500ms), "Frame token did not refill gradually");
    require(limiter.admit(start + 1s) && !limiter.admit(start + 1s), "Frame bucket refilled all at once");
    dc24h::security::FrameLimiter paced(8, 2);
    require(paced.admit(start) && paced.admit(start) && !paced.admit(start), "Explicit burst ignored");
    require(paced.admit(start + 125ms), "Explicit burst changed the refill rate");
    dc24h::security::TokenBucket attempts({3, 1});
    require(attempts.admit(start), "Initial attempt credit");
    require(attempts.ready_at(start + 1ns) == start + 333333334ns, "Rearm rounded token deadline down");
    require(!attempts.admit(start + 333333333ns) && attempts.admit(start + 333333334ns), "Fractional credit lost");
}

void check_decode_deadline() {
    using namespace std::chrono_literals;
    using namespace dc24h::security;
    const Clock::time_point start{};
    FrameDeadline expired;
    expired.observe(start, 2s);
    expired.decoded(start, start + 1s, true, false, 1s);
    expired.observe(start + 1s, 2s);
    expired.decoded(start + 1s, start + 2s, false, false, 1s);
    require(expired.next() == start + 2s, "completed decoder cleared an expired deadline");

    FrameDeadline restarted;
    restarted.observe(start, 2s);
    restarted.decoded(start, start + 1s, false, false, 1s);
    restarted.observe(start + 1s, 2s);
    require(restarted.next() == start + 3s, "next frame inherited the previous deadline");
    restarted.decoded(start + 1s, start + 1s, true, true, 1s);
    require(restarted.next() == start + 2s, "earlier discard deadline lost");
    restarted.decoded(start + 1s, start + 2s, false, false, 1s);
    require(restarted.next() == start + 2s, "consuming the discard LF cleared an expired deadline");
}
} // namespace
int main() {
    try {
        check_validation();
        check_peers();
        check_frames();
        bounded_map_and_pruning();
        check_ipv6_prefixes();
        check_input_budget();
        check_decode_deadline();
        std::cout << "Security quotas and validation OK\n";
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
