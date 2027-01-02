#include "dc24h/security/limits.hpp"
#include "../src/platform/windows/deadlines.hpp"
#include <chrono>
#include <iostream>
#include <limits>
#include <stdexcept>

namespace {
using namespace dc24h::security;
using namespace std::chrono_literals;
void require(bool value,const char* reason) { if (!value) { throw std::runtime_error(reason); } }
void budgets() {
    NegotiationBudget bytes(10,3);
    require(bytes.admit_bytes(0)&&bytes.admit_bytes(4)&&bytes.admit_bytes(6)&&bytes.bytes()==10,"Exact byte cap");
    require(!bytes.admit_bytes(1)&&bytes.failed()&&!bytes.admit_bytes(0)&&!bytes.admit_frame(),"Byte failure not sticky");
    NegotiationBudget frames(10,2);
    require(frames.admit_frame()&&frames.admit_frame()&&frames.frames()==2,"Exact frame cap");
    require(!frames.admit_frame()&&!frames.admit_bytes(1),"Frame failure not sticky");
    NegotiationBudget overflow(std::numeric_limits<std::size_t>::max(),1);
    require(overflow.admit_bytes(std::numeric_limits<std::size_t>::max())&&!overflow.admit_bytes(1),"Byte counter overflow");
    NegotiationBudget fragmented(65536,64);
    for (int i=0;i<65536;++i) { require(fragmented.admit_bytes(1),"Fragmentation changes byte budget"); }
    for (int i=0;i<64;++i) { require(fragmented.admit_frame(),"Frame cap before boundary"); }
    require(!fragmented.admit_bytes(1)&&fragmented.bytes()==65536,"Cumulative budget reset");
}
void pending() {
    Limits limits;limits.max_pending_logins=2;limits.max_pending_per_ip=1;limits.max_connections_per_ip=2;
    PeerLimiter peers(limits);const Clock::time_point start{};
    require(peers.admit("4:A",start)&&!peers.admit("4:A",start),"Per-IP pending bypass");
    require(peers.admit("6:B",start)&&!peers.admit("4:C",start),"Global pending bypass");
    require(peers.pending_logins()==2&&peers.tracked_peers()==2,"Denied global admission allocated state");
    peers.complete_login("4:A");
    require(peers.pending_logins()==1&&peers.admit("4:A",start),"Completed login retained pending slot");
    require(!peers.admit("4:A",start),"Active limit lost after ready");
    peers.release("4:A",false);require(peers.pending_logins()==2,"Ready release consumed another pending slot");
    peers.release("4:A");peers.release("6:B");peers.release("missing");peers.complete_login("missing");
    require(peers.pending_logins()==0,"Pending slot leaked");
    require(peers.admit("4:C",start),"Released pending capacity unusable");peers.release("4:C");
}
void tls_handshakes() {
    using Admission = PeerLimiter::Admission;
    Limits limits;
    limits.max_tls_handshakes = 2;
    limits.max_tls_handshakes_per_ip = 1;
    PeerLimiter peers(limits, 3);
    const Clock::time_point now{};
    require(peers.admit("4:A", now, true) == Admission::accepted, "First TLS reservation");
    const auto per_ip = peers.admit_with_details("4:A", now, true);
    require(per_ip.status == Admission::tls_handshake_limit && !per_ip.shared_limit, "Per-IP TLS limit ignored");
    require(peers.admit("6:B", now, true) == Admission::accepted, "Second TLS reservation");
    const auto shared_tls = peers.admit_with_details("4:C", now, true);
    require(shared_tls.status == Admission::tls_handshake_limit && shared_tls.shared_limit, "Global TLS limit ignored");
    require(peers.admit("4:A", now), "TLS reservations consumed the shared capacity");
    peers.cancel_admission("6:B", true);
    require(peers.admit("4:C", now, true) == Admission::accepted, "Admission rollback leaked a TLS reservation");
    peers.release_tls_handshake("4:A");
    require(peers.pending_logins() == 3, "TLS completion released an ADC login reservation");
    peers.release("4:A");
    require(peers.admit("4:A", now, true) == Admission::accepted, "Completed TLS kept its handshake reservation");

    limits.max_pending_logins = 2;
    PeerLimiter reserved(limits, 3);
    require(reserved.admit("4:A", now, true) == Admission::accepted, "First TLS handshake in small hub");
    require(reserved.admit("6:B", now, true) == Admission::tls_handshake_limit, "TLS used reserved pending capacity");
    require(reserved.admit("6:B", now), "Reserved pending capacity denied a plain connection");
    for (const bool tls : {false, true}) {
        const auto shared_pending = reserved.admit_with_details("4:C", now, tls);
        require(shared_pending.status == Admission::quota && shared_pending.shared_limit, "Shared pending-login limit ignored");
    }
}
void identity_windows() {
    Limits limits;limits.max_identity_checks_per_second=1;limits.max_identity_checks_per_minute=1;
    PeerLimiter peers(limits);const Clock::time_point start{};
    require(!peers.identity_check("4:A",start)&&peers.tracked_peers()==0,"Unadmitted check allocated state");
    require(peers.admit("4:A",start)&&peers.admit("4:B",start),"Fixture admission");
    require(peers.identity_check("4:A",start)&&!peers.identity_check("4:B",start+999ms),"Hub second quota");
    require(peers.identity_check("4:B",start+1s),"Denied global check charged per-IP budget/reset early");
    require(!peers.identity_check("4:A",start+59999ms),"IP minute reset early");
    require(peers.identity_check("4:A",start+60s),"IP minute never resets");
    peers.complete_login("4:A");require(!peers.identity_check("4:A",start+60s),"Ready-only IP accepted initial identity work");
    peers.release("4:A",false);peers.release("4:B");
    require(peers.admit("4:B",start+60s)&&!peers.identity_check("4:B",start+60s),"Reconnect reset a live identity window");
    require(peers.identity_check("4:B",start+61s),"Identity budget failed after minute");peers.release("4:B");
    // Admission-window expiry must not prune a later identity-check window.
    PeerLimiter late(limits);require(late.admit("4:Late",start),"Late fixture");
    require(late.identity_check("4:Late",start+59s),"Late identity rejected");late.release("4:Late");
    require(late.admit("4:Late",start+60s)&&!late.identity_check("4:Late",start+60s),"Pruning reset a newer identity window");
    late.release("4:Late");require(late.admit("4:Other",start+120s),"Expired identity entry not reusable");
    require(late.tracked_peers()==1,"Inactive expired identity retained");late.release("4:Other");
    PeerLimiter deferred(limits);
    require(deferred.admit("4:A",start)&&deferred.admit("4:B",start),"Deferred fixture");
    require(deferred.identity_check("4:A",start)&&!deferred.identity_check("4:B",start),"Deferred global gate");
    require(deferred.identity_check("4:B",start+59s)&&!deferred.identity_check("4:B",start+60s),
            "Global denial started the IP window before its first charged attempt");
    require(deferred.identity_check("4:B",start+119s),"Charged IP window did not expire");
    deferred.release("4:A");deferred.release("4:B");
}
void terminal_close_deadline() {
    const Clock::time_point start{};
    require(terminal_deadline({}, {}, 2s) == Clock::time_point::max(), "Open connection has a close deadline");
    require(terminal_deadline({}, start, 2s) == start + 2s, "TCP half-close did not start a deadline");
    require(terminal_deadline(start, {}, 2s) == start + 2s, "Protocol close did not start a deadline");
    require(terminal_deadline(start + 1s, start, 2s) == start + 2s, "Protocol close extended the TCP half-close deadline");
    require(terminal_deadline(start, start + 1s, 2s) == start + 2s, "TCP half-close extended the protocol close deadline");
}
void windows_completion_deadlines() {
    using dc24h::windows::Deadline;
    const Limits limits;
    const Clock::time_point start{};
    const auto forever = Clock::time_point::max();
    dc24h::windows::TransportDeadlines times{start, start, forever, forever, {}, {}, false, true, true};
    require(times.next(limits, 10min) == start + limits.tls_handshake_timeout, "TLS handshake deadline was not scheduled");
    require(times.next(limits, 2s) == start + 2s && times.expired(start + 2s, limits, 2s) == Deadline::handshake,
        "Shorter idle deadline did not limit the handshake");
    require(times.expired(start + limits.tls_handshake_timeout - 1ms, limits) == Deadline::none, "Early TLS completion rejected");
    require(times.expired(start + limits.tls_handshake_timeout, limits) == Deadline::handshake, "Late TLS completion accepted");
    times.handshake = false;
    require(times.next(limits, 10min) == start + limits.login_timeout, "Login deadline was not scheduled");
    require(times.expired(start + limits.login_timeout - 1ms, limits) == Deadline::none, "Early login completion rejected");
    require(times.expired(start + limits.login_timeout, limits) == Deadline::login, "Late login completion accepted");
    times.output = start + limits.login_timeout;
    require(times.expired(times.output, limits) == Deadline::output, "Stalled output scheduled terminal output");
    times.partial = times.output;
    require(times.expired(times.partial, limits) == Deadline::partial, "Partial frame timeout lost its terminal cause");
    times.closing = start + limits.login_timeout;
    require(times.next(limits, 10min) == *times.closing + limits.close_timeout, "Close did not replace negotiation deadlines");
    require(times.expired(*times.closing + limits.close_timeout - 1ms, limits) == Deadline::none, "Graceful terminal output discarded at login deadline");
    require(times.expired(*times.closing + limits.close_timeout, limits) == Deadline::terminal, "Terminal deadline restarted by late completion");
    times.immediate = true;
    require(times.next(limits, 10min) == Clock::time_point::min(), "Forced close did not schedule immediate work");
    require(times.expired(*times.closing, limits) == Deadline::immediate, "Forced close retried pending output");

    times = {start, start, forever, forever, {}, start + 1s, false, false, false};
    const auto eof_deadline = *times.eof + limits.close_timeout;
    require(times.expired(eof_deadline - 1ms, limits) == Deadline::none, "TCP half-close discarded pending output before grace expired");
    times.last = eof_deadline - 1ms;
    times.output = times.last + limits.output_timeout;
    times.closing = times.last;
    require(times.next(limits, 10min) == eof_deadline, "TCP half-close deadline was replaced by a later deadline");
    require(times.expired(eof_deadline, limits) == Deadline::terminal, "Output progress or protocol close extended the TCP half-close deadline");

    times = {start, start, forever, forever, {}, {}, false, false, false};
    require(times.expired(start + 1s, limits, 2s) == Deadline::none, "Windows rejected a ready session before configured idle expiry");
    require(times.expired(start + 2s, limits, 2s) == Deadline::idle, "Windows ignored configured idle expiry");
    require(times.expired(start + 20min, limits, 0s) == Deadline::none, "Windows expired a ready session with idle expiry disabled");
    require(times.next(limits, 0s) == forever, "Idle ready session without expiry has scheduled work");
    times.negotiating = true;
    auto extended = limits;
    extended.login_timeout = 20min;
    require(times.next(extended, 0s) == start + 10min, "Negotiation fallback idle deadline was not scheduled");
    require(times.expired(start + 10min, extended, 0s) == Deadline::idle, "Windows disabled idle expiry during negotiation");
}
}
int main() {
    try { budgets();pending();tls_handshakes();identity_windows();terminal_close_deadline();windows_completion_deadlines();std::cout<<"PASS: negotiation budgets, TLS reservations, completion deadlines and shared identity windows\n"; }
    catch (const std::exception& error) { std::cerr<<"FAIL: "<<error.what()<<'\n';return 1; }
}
