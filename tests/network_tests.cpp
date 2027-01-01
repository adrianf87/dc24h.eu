#include "dc24h/network/tcp_server.hpp"
#include "dc24h/adc/identity_hash.hpp"
#include "dc24h/core/server.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/users/session.hpp"
#include "../src/network/client_interest.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <exception>
#include <filesystem>
#include <functional>
#include <future>
#include <iostream>
#include <new>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
using namespace std::chrono_literals;

enum class Fault { none, watch, fatal_watch, transport, session, protocol, parser, frame_quota, parser_work,
                   byte_rate, decode_deadline, hangup, moderation };

struct FaultFixture {
    std::array<sockaddr_storage, 2> addresses{};
    std::array<int, 2> listener_fds{-1, -1};
    std::atomic<unsigned> listener_mask{}, rearm_errors{}, rollback_count{}, client_unwatched{};
    std::atomic<unsigned> allocation_errors{};
    std::atomic<unsigned> decode_pauses{};
    std::atomic<bool> armed{};
    std::atomic<bool> waiting_for_moderation{};
    int ipv6_only{-1};
    Fault fault;
    int fault_fd{-1};
    std::uint64_t fault_token{};
    std::size_t parser_allocation_size{};
    bool fail_allocation{}, saw_session{};
    unsigned allocations_after_session{};
    std::function<void(std::span<const epoll_event>)> after_wait{};
};

// Set only on the reactor thread for this executable's loopback fixtures.
thread_local FaultFixture* faults = nullptr;
// Set around a direct PeerLimiter admission on the test thread.
thread_local int peer_allocations_before_failure = -1;
} // namespace

extern "C" int __real_epoll_ctl(int, int, int, epoll_event*);
extern "C" int __wrap_epoll_ctl(int epoll, int operation, int fd, epoll_event* event) {
    auto* test = faults;
    if (!test) { return __real_epoll_ctl(epoll, operation, fd, event); }
    if (operation == EPOLL_CTL_ADD && event->data.u64 >= 1 && event->data.u64 <= 2) {
        const auto index = static_cast<std::size_t>(event->data.u64 - 1);
        if (index == 1 && test->fault == Fault::watch && test->listener_fds[index] != -1 && test->rearm_errors < 2) {
            errno = test->rearm_errors.fetch_add(1) == 0 ? ENOMEM : ENOSPC;
            return -1;
        }
        const int result = __real_epoll_ctl(epoll, operation, fd, event);
        if (result == 0) {
            if (test->listener_fds[index] == -1) {
                socklen_t size = sizeof(test->addresses[index]);
                (void)::getsockname(fd, reinterpret_cast<sockaddr*>(&test->addresses[index]), &size);
                if (test->addresses[index].ss_family == AF_INET6) {
                    size = sizeof(test->ipv6_only);
                    (void)::getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &test->ipv6_only, &size);
                }
            }
            test->listener_fds[index] = fd;
            test->listener_mask.fetch_or(1U << index);
        }
        return result;
    }
    if (operation == EPOLL_CTL_ADD && event->data.u64 > 2 && test->armed.exchange(false)) {
        if (test->fault == Fault::watch) { errno = ENOSPC; return -1; }
        if (test->fault == Fault::fatal_watch) { errno = EINVAL; return -1; }
        const int result = __real_epoll_ctl(epoll, operation, fd, event);
        if (result == 0) {
            test->fault_fd = fd;
            test->fault_token = event->data.u64;
            test->fail_allocation = test->fault == Fault::transport || test->fault == Fault::session || test->fault == Fault::protocol;
        }
        return result;
    }
    const int result = __real_epoll_ctl(epoll, operation, fd, event);
    if (operation == EPOLL_CTL_DEL && result == 0) {
        for (std::size_t index = 0; index < test->listener_fds.size(); ++index) {
            if (fd != test->listener_fds[index]) { continue; }
            test->listener_mask.fetch_and(~(1U << index));
            if (test->rearm_errors != 0) { ++test->rollback_count; }
        }
        if (fd == test->fault_fd) {
            ++test->client_unwatched;
            test->fault_fd = -1;
            test->fault_token = 0;
            test->fail_allocation = false;
        }
    }
    return result;
}

extern "C" int __real_epoll_wait(int, epoll_event*, int, int);
extern "C" int __wrap_epoll_wait(int epoll, epoll_event* events, int maximum, int timeout) {
    if (faults && faults->fault == Fault::moderation) {
        // Keep the owner in epoll until the request reaches its slot.
        faults->waiting_for_moderation = true;
        timeout = -1;
    }
    const auto count = __real_epoll_wait(epoll, events, maximum, timeout);
    if (faults && faults->fault == Fault::hangup && faults->fault_token != 0) {
        for (int i = 0; i < count; ++i) {
            if (events[i].data.u64 == faults->fault_token && (events[i].events & (EPOLLIN | EPOLLRDHUP)) != 0) {
                events[i].events = EPOLLHUP;
            }
        }
    }
    if (count > 0 && faults && faults->after_wait) {
        faults->after_wait({events, static_cast<std::size_t>(count)});
    }
    return count;
}

extern "C" ssize_t __real_recv(int, void*, std::size_t, int);
extern "C" ssize_t __wrap_recv(int fd, void* buffer, std::size_t size, int flags) {
    const bool fixture_peer = faults && fd == faults->fault_fd;
    // Simulate short reads for an ordinary handshake that spans multiple turns.
    if (fixture_peer && faults->fault == Fault::hangup) { size = std::min<std::size_t>(size, 2); }
    const auto received = __real_recv(fd, buffer, size, flags);
    if (fixture_peer && received > 0 && faults->parser_allocation_size != 0) { faults->fail_allocation = true; }
    return received;
}

// Wrap the native allocator only between the fixture's client watch and its
// first matching allocation. libstdc++ and ASan keep their real allocators.
extern "C" void* __real__Znwm(std::size_t);
extern "C" void* __wrap__Znwm(std::size_t size) {
    if (peer_allocations_before_failure == 0) {
        peer_allocations_before_failure = -1;
        throw std::bad_alloc();
    }
    if (peer_allocations_before_failure > 0) { --peer_allocations_before_failure; }
    auto* test = faults;
    if (test && test->fail_allocation) {
        // After the model, admission allocates the registry node and then the
        // protocol peer. Fail each independently, before the admission commit.
        if ((test->fault == Fault::transport && size >= dc24h::network::read_buffer_bytes) ||
            (test->saw_session && test->fault == Fault::session && test->allocations_after_session == 0) ||
            (test->saw_session && test->fault == Fault::protocol && test->allocations_after_session == 1) ||
            (test->parser_allocation_size != 0 && size == test->parser_allocation_size)) {
            test->fail_allocation = false;
            test->parser_allocation_size = 0;
            if (test->fault == Fault::decode_deadline) {
                ++test->decode_pauses;
                std::this_thread::sleep_for(1100ms);
                return __real__Znwm(size);
            }
            ++test->allocation_errors;
            throw std::bad_alloc();
        }
        if (test->saw_session) { ++test->allocations_after_session; }
        test->saw_session |= size == sizeof(dc24h::users::Session);
    }
    return __real__Znwm(size);
}

namespace {
void require(bool condition, const char* message) {
    if (!condition) { throw std::runtime_error(message); }
}

void peer_reservation_allocation_rollback() {
    using namespace dc24h::security;
    constexpr std::string_view prefix("\x20\x01\x0d\xb8\0\x01\0\0", 8);
    const std::string address = "6:2001:db8:1::1";
    const Clock::time_point now{};
    Limits limits;
    limits.limit_ipv6_48 = true;
    limits.max_accepts_per_minute = 1;
    limits.ipv6_64.admissions = {60, 1};
    limits.ipv6_48.admissions = {60, 1};

    int failures = 0;
    bool completed = false;
    for (int budget = 0; budget < 32 && !completed; ++budget) {
        PeerLimiter limiter(limits, 3);
        const auto empty = [&] {
            return limiter.tracked_peers() == 0 && limiter.tracked_ipv6_64() == 0 &&
                   limiter.tracked_ipv6_48() == 0 && limiter.pending_logins() == 0 && limiter.tls_handshakes() == 0;
        };
        auto outcome = PeerLimiter::Admission::quota;
        try {
            peer_allocations_before_failure = budget;
            outcome = limiter.admit(address, now, true, prefix);
            peer_allocations_before_failure = -1;
            completed = true;
        } catch (const std::bad_alloc&) {
            ++failures;
            require(empty(), "Partial admission retained address or prefix state");
            outcome = limiter.admit(address, now, true, prefix);
        }
        require(outcome == PeerLimiter::Admission::accepted && limiter.pending_logins() == 1 &&
                limiter.tls_handshakes() == 1 && limiter.tracked_peers() == 1 &&
                limiter.tracked_ipv6_64() == 1 && limiter.tracked_ipv6_48() == 1,
                "Admission could not recover its address, prefix and handshake reservations");
        limiter.cancel_admission(address, true);
        require(empty(), "Canceling the retry retained a reservation or its history");
    }
    require(failures >= 3 && completed, "Allocation checks missed the address and prefix reservation stages");
}

#include "network_tests_admission.inc"

void listeners_close_before_drain_callback(dc24h::logging::Logger& logger) {
    FaultFixture fixture{.fault = Fault::none};
    dc24h::network::Options options;
    options.listeners = {{"127.0.0.1", 0}};
    dc24h::network::TcpServer server(logger, options);
    std::exception_ptr error;
    bool checked = false;
    auto worker = run_with_faults(server, fixture, error, [&] {
        const int probe = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        require(probe >= 0, "Cannot create drain test probe");
        const auto result = ::connect(probe, reinterpret_cast<const sockaddr*>(&fixture.addresses[0]), sizeof(sockaddr_in));
        const int connect_error = errno;
        ::close(probe);
        require(result < 0 && connect_error == ECONNREFUSED, "Listener remained reachable during the drain callback");
        checked = true;
    });
    wait_for([&] { return server.listeners_ready(); }, "Drain fixture never listened");
    const LoopbackClient existing(fixture.addresses[0]);
    existing.negotiate();
    server.request_stop();
    existing.expect_closed();
    worker.join();
    if (error) { std::rethrow_exception(error); }
    require(checked, "Drain callback did not run");
}

#include "network_tests_session_transport.inc"

void lifecycle_and_rollback(dc24h::logging::Logger& logger) {
    // Keep a real bound socket open so startup failure is deterministic, without a port race.
    const int occupied = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    require(occupied >= 0, "Cannot create occupied port fixture");
    struct Cleanup { int fd; ~Cleanup() { ::close(fd); } } cleanup{occupied};
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    require(::bind(occupied, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0, "Cannot bind fixture");
    require(::listen(occupied, 1) == 0, "Cannot listen on fixture");
    socklen_t size = sizeof(address);
    require(::getsockname(occupied, reinterpret_cast<sockaddr*>(&address), &size) == 0, "Cannot get fixture port");
    dc24h::network::Options options;
    options.listeners = {{"127.0.0.1", 0}, {"127.0.0.1", ntohs(address.sin_port)}};

    dc24h::network::TcpServer cancelled(logger, options);
    cancelled.request_stop();
    cancelled.request_stop();
    cancelled.run(); // Would fail to bind the second listener if early stop were lost.
    require(cancelled.statistics().active == 0, "Cancelled server has active clients");
    bool rejected = false;
    try { cancelled.run(); } catch (const std::logic_error&) { rejected = true; }
    require(rejected, "Reusing Network run was accepted");

    const auto baseline = fd_count();
    for (int iteration = 0; iteration < 30; ++iteration) {
        dc24h::network::TcpServer network(logger, options);
        dc24h::core::Server core(logger, &network);
        const auto before = fd_count();
        bool failed = false;
        try { core.run(); } catch (const std::system_error&) { failed = true; }
        require(failed, "Occupied listener startup unexpectedly succeeded");
        require(core.state() == dc24h::core::State::stopped, "Core state not stopped after startup failure");
        require(network.statistics().active == 0, "Failed Network has active clients");
        require(fd_count() == before, "Partial listener startup leaked descriptors");
    }
    require(fd_count() == baseline, "Network lifetime leaked eventfd descriptors");
}
} // namespace

int main() {
    try {
        dc24h::logging::Logger logger;
        parser();
        limits(logger);
        peer_reservation_allocation_rollback();
        tcp_protection();
        half_close_interest();
        lifecycle_and_rollback(logger);
        consistent_statistics_during_admission(logger);
        consistent_statistics_during_ban_refresh(logger);
        listeners_close_before_drain_callback(logger);
        exceptional_session_cleanup(logger);
        apply_live_preferences_before_input(logger);
        moderation_deadline_and_recovery(logger);
        cancel_moderation_before_draining(logger, false);
        cancel_moderation_before_draining(logger, true);
        fatal_admission_accounting(logger);
        for (const auto fault : {Fault::watch, Fault::transport, Fault::session, Fault::protocol}) {
            admission_recovery(logger, fault);
        }
        admission_recovery(logger, Fault::watch, true);
        global_admission_budget(logger);
        ipv6_prefix_quota(logger);
        for (const auto fault : {Fault::parser, Fault::frame_quota, Fault::parser_work, Fault::byte_rate,
                                 Fault::decode_deadline, Fault::hangup}) {
            parser_and_hangup_recovery(logger, fault);
        }
        std::cout << "PASS: network lifecycle, admission recovery, pre-parser quotas, deadlines and HUP drain\n";
        return 0;
    } catch (const std::exception& error) {
        peer_allocations_before_failure = -1;
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
