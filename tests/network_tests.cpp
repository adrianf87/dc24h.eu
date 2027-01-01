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

template<class Action> void invalid(Action action) {
    bool rejected = false;
    try { action(); } catch (const std::invalid_argument&) { rejected = true; }
    require(rejected, "Invalid configuration was accepted");
}

std::size_t fd_count() {
    std::size_t count = 0;
    for ([[maybe_unused]] const auto& entry : std::filesystem::directory_iterator("/proc/self/fd")) { ++count; }
    return count;
}

template<class Condition> void wait_for(Condition condition, const char* message) {
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (!condition()) {
        require(std::chrono::steady_clock::now() < deadline, message);
        std::this_thread::sleep_for(2ms);
    }
}

std::jthread run_with_faults(dc24h::network::TcpServer& server, FaultFixture& fixture, std::exception_ptr& error,
                            std::function<void()> draining = {}) {
    return std::jthread([&, draining = std::move(draining)](std::stop_token token) {
        const std::stop_callback stop(token, [&] { server.request_stop(); });
        faults = &fixture;
        try { server.run({}, draining); }
        catch (...) { error = std::current_exception(); }
        faults = nullptr;
    });
}

class LoopbackClient final {
public:
    explicit LoopbackClient(const sockaddr_storage& address)
        : fd_(::socket(address.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0)) {
        require(fd_ >= 0, "Cannot create client fixture");
        const timeval timeout{4, 0};
        const auto size = address.ss_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
        if (::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
            ::connect(fd_, reinterpret_cast<const sockaddr*>(&address), static_cast<socklen_t>(size)) != 0) {
            ::close(fd_);
            throw std::runtime_error("Cannot connect client fixture");
        }
    }
    ~LoopbackClient() { ::close(fd_); }
    LoopbackClient(const LoopbackClient&) = delete;
    LoopbackClient& operator=(const LoopbackClient&) = delete;

    void write(std::string_view bytes) const {
        require(::send(fd_, bytes.data(), bytes.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(bytes.size()), "Cannot send fixture input");
    }
    void finish_writing() const {
        require(::shutdown(fd_, SHUT_WR) == 0, "Cannot half-close fixture input");
    }
    std::string negotiate() const {
        constexpr std::string_view prefix = "ISUP ADBASE ADTIGR\nISID ";
        write("HSUP ADBASE ADTIGR\n");
        std::string reply;
        while (reply.size() < prefix.size() + 5) {
            std::array<char, 128> bytes{};
            const auto used = ::recv(fd_, bytes.data(), bytes.size(), 0);
            require(used > 0, "Hub did not accept and negotiate the client");
            reply.append(bytes.data(), static_cast<std::size_t>(used));
        }
        require(reply.starts_with(prefix) && reply.ends_with('\n'), "Incomplete SUP/SID reply");
        return reply.substr(prefix.size(), 4);
    }
    void expect_closed() const {
        char byte{};
        const auto received = ::recv(fd_, &byte, sizeof(byte), 0);
        require(received == 0 || (received == -1 && errno == ECONNRESET), "Rejected client socket retained");
    }
    std::string drain() const {
        std::string reply;
        std::array<char, 128> buffer{};
        for (auto count = ::recv(fd_, buffer.data(), buffer.size(), 0); count != 0;
             count = ::recv(fd_, buffer.data(), buffer.size(), 0)) {
            require(count > 0 && reply.size() < 1024, "Missing or unbounded terminal reply");
            reply.append(buffer.data(), static_cast<std::size_t>(count));
        }
        return reply;
    }

private:
    int fd_;
};

bool ipv6_available() {
    const int fd = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0 && (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT)) { return false; }
    require(fd >= 0, "Cannot create IPv6 test probe");
    sockaddr_in6 address{};
    address.sin6_family = AF_INET6;
    address.sin6_addr = in6addr_loopback;
    const int result = ::bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address));
    const int error = errno;
    ::close(fd);
    if (result != 0 && error == EADDRNOTAVAIL) { return false; }
    require(result == 0, "Cannot bind IPv6 test probe");
    return true;
}

void admission_recovery(dc24h::logging::Logger& logger, Fault fault, bool stop_during_retry = false) {
    const auto baseline = fd_count();
    {
        FaultFixture fixture{.fault = fault};
        dc24h::network::Options options;
        const bool dual_stack = fault == Fault::watch && ipv6_available();
        options.listeners = {{"127.0.0.1", 0}, {dual_stack ? "::1" : "127.0.0.1", 0}};
        options.security.max_pending_logins = 2;
        options.security.max_pending_per_ip = 2;
        options.security.max_accepts_per_minute = 3;
        dc24h::network::TcpServer server(logger, options);
        std::exception_ptr error;
        auto worker = run_with_faults(server, fixture, error);
        wait_for([&] { return server.listeners_ready(); }, "Listeners never became ready");
        require(fixture.listener_mask == 3 && server.listeners_started(), "Missing startup listeners");
        if (dual_stack) { require(fixture.ipv6_only == 1, "IPv6 socket must have IPV6_V6ONLY"); }
        // The reactor publishes the initial bound addresses before readiness.
        const auto addresses = fixture.addresses;
        const LoopbackClient existing(addresses[0]);
        wait_for([&] { return server.statistics().sessions_created == 1; }, "Initial connection never committed");
        fixture.armed = true;
        const LoopbackClient rejected(addresses[0]);
        rejected.expect_closed();
        wait_for([&] { return server.statistics().accept_pauses == 1; }, "Accept cooldown not observed");
        const auto paused = server.statistics();
        require(server.listeners_started() && !server.listeners_ready() && fixture.listener_mask == 0 &&
                paused.accept_cooldown && !paused.accepting && paused.connection_capacity_available,
                "Cooldown reported as ready or changed bound/capacity state");
        require(paused.active == 1 && paused.accepted == 1 && paused.rejected == 1 &&
                paused.sessions_created == 1 && paused.sessions_completed == 0, "Failed admission changed committed counters");
        wait_for([&] {
            const auto capacity = server.statistics().user_capacity_status;
            return capacity && capacity->admission.paused == dc24h::users::AdmissionPause::resources &&
                capacity->admission.resource_pauses == 1 && capacity->admission.descriptor_pauses == 0;
        }, "Resource pause was not visible in session capacity");
        if (fault == Fault::watch) {
            wait_for([&] { return fixture.rollback_count >= 1; }, "Missing partial listener rollback");
            require(!server.listeners_ready() && fixture.listener_mask == 0, "Partial listener set published readiness");
            if (!stop_during_retry) {
                wait_for([&] { return fixture.rollback_count == 2; }, "Second listener rearm failure was not retried");
                require(!server.listeners_ready() && fixture.listener_mask == 0, "Repeated rearm failure left a listener watched");
            }
        } else {
            require(fixture.allocation_errors == 1 && fixture.client_unwatched == 1, "Missing allocation rollback or client unwatch");
        }
        existing.negotiate();
        if (!stop_during_retry) {
            wait_for([&] { return server.listeners_ready(); }, "Listener set did not recover");
            require(fixture.listener_mask == 3 && server.statistics().accept_pauses == 1, "Invalid recovery state");
            wait_for([&] {
                const auto capacity = server.statistics().user_capacity_status;
                return capacity && !capacity->admission.paused && capacity->admission.resource_pauses == 1;
            }, "Accept recovery did not clear the cause or retained repeated retries");
            for (std::size_t i = 0; i < addresses.size(); ++i) {
                {
                    const LoopbackClient recovered(addresses[i]);
                    recovered.negotiate();
                }
                wait_for([&] { return server.statistics().active == 1; }, "Recovered client did not release its slot");
            }
        }
        server.request_stop();
        worker.join();
        if (error) { std::rethrow_exception(error); }
        const auto stopped = server.statistics();
        require(!server.listeners_started() && !server.listeners_ready() && stopped.active == 0 &&
                stopped.closed == stopped.accepted && stopped.sessions_completed == stopped.sessions_created,
                "Stop left a listener or session active");
    }
    require(fd_count() == baseline, "Admission or rearm leaked descriptors");
}

void parser_and_hangup_recovery(dc24h::logging::Logger& logger, Fault fault) {
    const auto baseline = fd_count();
    {
        FaultFixture fixture{.fault = fault};
        dc24h::network::Options options;
        options.listeners = {{"127.0.0.1", 0}, {"127.0.0.1", 0}};
        constexpr std::string_view header = "HMSG ";
        std::string body = std::string(header) + "Café";
        const bool full_frame = fault == Fault::parser_work || fault == Fault::byte_rate;
        const bool quota = full_frame || fault == Fault::frame_quota;
        body.resize(full_frame ? 16384 : body.size() + 164, 'a');
        const auto input = fault == Fault::hangup ? std::string(24, '\n') + "HSUP ADBASE ADTIGR\n" :
            (quota ? "\n" : "") + body + '\n';
        if (fault != Fault::hangup) {
            // NFC reserves one UTF-32 slot per byte of the decoded parameter.
            fixture.parser_allocation_size = (body.size() - header.size()) * sizeof(std::int32_t);
        }
        if (fault == Fault::frame_quota) { options.security.max_frames_per_second = 1; }
        if (fault == Fault::parser_work) { options.security.parser_work = {1, dc24h::security::parser_work_units(16384)}; }
        if (fault == Fault::byte_rate) { options.security.input_per_connection = {1, 16385}; }
        if (fault == Fault::decode_deadline) { options.security.partial_frame_timeout = 1s; }
        dc24h::network::TcpServer server(logger, options);
        std::exception_ptr error;
        auto worker = run_with_faults(server, fixture, error);
        wait_for([&] { return server.listeners_ready(); }, "Fixture listeners never became ready");
        const LoopbackClient existing(fixture.addresses[0]);
        wait_for([&] { return server.statistics().sessions_created == 1; }, "Healthy fixture was not accepted");
        fixture.armed = true;
        const LoopbackClient peer(fixture.addresses[0]);
        peer.write(input);
        if (quota || fault == Fault::decode_deadline) {
            require(peer.drain().starts_with("ISTA 240 "), "Missing terminal security status");
        }
        else { peer.expect_closed(); }
        wait_for([&] { return server.statistics().closed == 1; }, "Input fixture did not release its session");
        const auto measured = server.statistics();
        require(measured.active == 1 && measured.accepted == 2 && measured.rejected == 0 && fixture.client_unwatched == 1 &&
                measured.accept_pauses == 0 && server.listeners_ready(), "Input fault disturbed healthy client or listeners");
        if (fault == Fault::hangup) {
            require(measured.adc_keepalives == 24 && measured.adc_frames == 1 && measured.received_bytes == input.size(),
                    "HUP lost input across read turns");
        } else if (quota) {
            require(fixture.allocation_errors == 0 && measured.security_closed == 1 && measured.adc_keepalives == 1 &&
                    measured.adc_frames == 0 && measured.adc_invalid == 0, "Over-quota frame reached the parser");
            require(measured.transport_security.parser_work_closed == (fault == Fault::parser_work ? 1U : 0U) &&
                    measured.transport_security.input_rate_closed == (fault == Fault::byte_rate ? 1U : 0U),
                    "Wrong input quota recorded");
        } else if (fault == Fault::decode_deadline) {
            require(fixture.decode_pauses == 1 && measured.security_closed == 1 &&
                    measured.adc_frames == 0 && measured.adc_invalid == 0, "Expired decoding result dispatched");
        } else {
            require(fixture.allocation_errors == 1 && measured.adc_frames == 0 && measured.adc_invalid == 0,
                    "Parser allocation failure committed a frame or was counted as invalid input");
        }
        existing.negotiate();
        const LoopbackClient next(fixture.addresses[1]);
        next.negotiate();
        server.request_stop();
        worker.join();
        if (error) { std::rethrow_exception(error); }
        require(server.statistics().sessions_completed == 3, "Input fixture leaked a session");
    }
    require(fd_count() == baseline, "Input fault leaked descriptors");
}

void global_admission_budget(dc24h::logging::Logger& logger) {
    FaultFixture fixture{.fault = Fault::none};
    dc24h::network::Options options;
    options.listeners = {{"127.0.0.1", 0}, {"127.0.0.1", 0}};
    options.security.accept_attempts = {1, 1};
    dc24h::network::TcpServer server(logger, options);
    std::exception_ptr error;
    auto worker = run_with_faults(server, fixture, error);
    wait_for([&] { return server.listeners_ready(); }, "Rate fixture listeners never became ready");
    const auto initial_observation = server.statistics().observed_unix_ms;
    require(initial_observation.has_value(), "Ready reactor must publish an observation timestamp");
    const LoopbackClient existing(fixture.addresses[0]);
    wait_for([&] { return server.statistics().transport_security.accept_rate_pauses == 1; }, "Rate pause was not observed");
    require(server.statistics().accept_cooldown && fixture.listener_mask == 0, "Rate pause left a listener watched");
    const LoopbackClient queued(fixture.addresses[1]);
    existing.negotiate();
    require(server.statistics().accepted == 1, "Second listener bypassed the global attempt budget");
    queued.negotiate();
    require(server.statistics().accepted == 2 && server.statistics().rejected == 0, "Queued client did not recover");
    wait_for([&] { return server.statistics().observed_unix_ms > initial_observation; },
             "Reactor observation timestamp never advanced");
    server.request_stop();
    worker.join();
    if (error) { std::rethrow_exception(error); }
}

void consistent_statistics_during_admission(dc24h::logging::Logger& logger) {
    using dc24h::network::Statistics;
    using dc24h::network::TcpServer;
    const auto consistent = [](const Statistics& sample) {
        const auto managed = sample.sessions_accepted + sample.sessions_negotiating +
            sample.sessions_identified + sample.sessions_ready + sample.sessions_closing + sample.sessions_closed;
        return sample.active == managed && sample.accepted == sample.active + sample.closed &&
            sample.sessions_created == sample.accepted && sample.sessions_completed == sample.closed &&
            sample.sessions_ready == sample.online_users &&
            (!sample.user_capacity_status || sample.user_capacity_status->usage.sessions.reserved == managed);
    };
    FaultFixture fixture{.fault = Fault::none};
    dc24h::network::Options options;
    options.listeners = {{"127.0.0.1", 0}};
    const TcpServer* source{};
    bool mixed_sample = false;
    // This callback runs after processing socket activity and before the next
    // publication. A statistics reader can observe precisely this point.
    options.current_hub_profile = [&]() -> std::shared_ptr<const dc24h::hub::Profile> {
        mixed_sample |= !consistent(source->statistics());
        return {};
    };
    TcpServer server(logger, options);
    source = &server;
    std::exception_ptr error;
    auto worker = run_with_faults(server, fixture, error);
    wait_for([&] { return server.listeners_ready(); }, "Statistics fixture listener never became ready");
    {
        const LoopbackClient client(fixture.addresses[0]);
        client.negotiate();
        wait_for([&] {
            const auto sample = server.statistics();
            return sample.sessions_created == 1 && sample.sent_bytes > 0;
        }, "Statistics fixture did not publish the negotiated connection");
    }
    wait_for([&] { return server.statistics().sessions_completed == 1; },
             "Statistics fixture did not publish the closed connection");
    server.request_stop();
    worker.join();
    if (error) { std::rethrow_exception(error); }
    require(!mixed_sample && consistent(server.statistics()),
            "Statistics combined transport and session counters from different reactor turns");
}

void consistent_statistics_during_ban_refresh(dc24h::logging::Logger& logger) {
    dc24h::network::Options options;
    options.bans = std::make_shared<const dc24h::bans::Directory>(std::vector<dc24h::bans::Rule>{});
    dc24h::network::TcpServer server(logger, options);
    constexpr std::uint64_t refresh_count = 10000;
    std::atomic<bool> finished{};
    std::jthread worker([&] {
        for (std::uint64_t refresh = 0; refresh < refresh_count; ++refresh) {
            server.note_ban_refresh(false);
            server.note_ban_refresh(true);
        }
        finished = true;
    });

    do {
        const auto sample = server.statistics().ban_refresh;
        require(sample.enabled && sample.failures == sample.reads + (sample.degraded ? 1U : 0U) &&
                ((sample.last_success_at != 0) == (sample.reads != 0)),
                "Ban refresh statistics combined different refresh results");
    } while (!finished);
    worker.join();

    const auto sample = server.statistics().ban_refresh;
    require(sample.reads == refresh_count && sample.failures == refresh_count && !sample.degraded,
            "Ban refresh statistics lost a completed refresh");
}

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

void exceptional_session_cleanup(dc24h::logging::Logger& logger) {
    FaultFixture fixture{.fault = Fault::none};
    std::atomic<bool> fail_reactor{};
    dc24h::network::Options options;
    options.listeners = {{"127.0.0.1", 0}};
    options.current_hub_profile = [&]() -> std::shared_ptr<const dc24h::hub::Profile> {
        if (fail_reactor) { throw std::runtime_error("Reactor fixture failure"); }
        return {};
    };
    dc24h::network::TcpServer server(logger, options);
    std::exception_ptr error;
    auto worker = run_with_faults(server, fixture, error);
    wait_for([&] { return server.listeners_ready(); }, "Cleanup fixture listener never became ready");
    const LoopbackClient ready(fixture.addresses[0]);
    const LoopbackClient negotiating(fixture.addresses[0]);
    const auto sid = ready.negotiate();
    const dc24h::adc::TigerDigest pid{};
    const auto digest = dc24h::adc::tiger192(pid);
    require(digest.has_value(), "Cannot prepare fixture identity");
    ready.write("BINF " + sid + " NICleanup ID" + dc24h::adc::tiger_base32(*digest) +
                " PD" + dc24h::adc::tiger_base32(pid) + "\n");
    wait_for([&] { return server.presence().count == 1 && server.statistics().sessions_negotiating == 1; },
             "Live ready and negotiating sessions were not published");

    fail_reactor = true;
    wait_for([&] { return !server.listeners_ready(); }, "Reactor did not exit after the fixture error");
    worker.join();
    bool expected_error = false;
    try { if (error) { std::rethrow_exception(error); } }
    catch (const std::runtime_error& failure) { expected_error = std::string_view(failure.what()) == "Reactor fixture failure"; }
    require(expected_error, "Reactor did not preserve the original error");
    const auto stopped = server.statistics();
    require(stopped.active == 0 && stopped.closed == 2 && stopped.sessions_created == 2 &&
            stopped.sessions_completed == 2 && stopped.successful_logins == 1,
            "Exceptional exit skipped managed session completion");
    require(stopped.sessions_accepted == 0 && stopped.sessions_negotiating == 0 && stopped.sessions_identified == 0 &&
            stopped.sessions_ready == 0 && stopped.sessions_closing == 0 && stopped.sessions_closed == 0 &&
            stopped.online_users == 0 && server.presence().count == 0, "Exceptional exit left live sessions published");
    negotiating.expect_closed();
    (void)ready.drain();
}

void apply_live_preferences_before_input(dc24h::logging::Logger& logger) {
    using dc24h::network::LiveSettings;
    using dc24h::network::TcpServer;
    FaultFixture fixture{.fault = Fault::none};
    dc24h::network::Options options;
    options.listeners = {{"127.0.0.1", 0}};
    options.chat.welcome_enabled = true;
    options.chat.welcome_message = "previous-welcome";
    auto active = std::make_shared<const LiveSettings>(options.idle_timeout, options.chat);
    auto updated_chat = options.chat;
    updated_chat.welcome_message = "updated-welcome";
    const auto updated = std::make_shared<const LiveSettings>(options.idle_timeout, updated_chat);
    std::atomic<bool> publish_on_read{};
    options.current_live_settings = [&] { return active; };
    fixture.after_wait = [&](std::span<const epoll_event> events) {
        // Simulate the worker publishing preferences while epoll is waking
        // for the next client input. Tokens 0 and 1 belong to the wakeup and listener.
        if (std::ranges::any_of(events, [](const epoll_event& event) {
                return event.data.u64 > 1 && (event.events & EPOLLIN) != 0;
            }) && publish_on_read.exchange(false)) {
            active = updated;
        }
    };
    TcpServer server(logger, options);
    std::exception_ptr error;
    auto worker = run_with_faults(server, fixture, error);
    wait_for([&] { return server.listeners_ready(); }, "Live preferences fixture never became ready");
    const LoopbackClient client(fixture.addresses[0]);
    const auto sid = client.negotiate();
    const dc24h::adc::TigerDigest pid{};
    const auto digest = dc24h::adc::tiger192(pid);
    require(digest.has_value(), "Cannot prepare live preferences fixture identity");
    publish_on_read = true;
    client.write("BINF " + sid + " NIPreferences ID" + dc24h::adc::tiger_base32(*digest) +
                 " PD" + dc24h::adc::tiger_base32(pid) + "\n");
    client.finish_writing();
    const auto welcome = client.drain();
    server.request_stop();
    worker.join();
    if (error) { std::rethrow_exception(error); }
    require(!publish_on_read && welcome.find("IMSG updated-welcome\n") != welcome.npos &&
            welcome.find("previous-welcome") == welcome.npos,
            "Login greeting used preferences older than the first input");
}

void moderation_deadline_and_recovery(dc24h::logging::Logger& logger) {
    FaultFixture fixture{.fault = Fault::moderation};
    dc24h::network::Options options;
    options.listeners = {{"127.0.0.1", 0}};
    dc24h::network::TcpServer server(logger, options);
    std::promise<void> resume;
    auto gate = resume.get_future();
    bool hold_first_request = true;
    bool late_action = false;
    fixture.after_wait = [&](std::span<const epoll_event> events) {
        if (!hold_first_request ||
            std::ranges::none_of(events, [](const epoll_event& event) { return event.data.u64 == 0; })) { return; }
        hold_first_request = false;
        fixture.waiting_for_moderation = false;
        require(gate.wait_for(5s) == std::future_status::ready, "Moderation caller missed its deadline");
    };

    std::exception_ptr error;
    auto worker = run_with_faults(server, fixture, error);
    wait_for([&] { return fixture.waiting_for_moderation.load(); }, "Moderation reactor never became ready");
    const auto started = std::chrono::steady_clock::now();
    const bool completed = server.run_moderation([&](dc24h::adc::LoginHub&) { late_action = true; });
    const auto elapsed = std::chrono::steady_clock::now() - started;
    resume.set_value();
    wait_for([&] { return fixture.waiting_for_moderation.load(); }, "Moderation reactor did not resume");
    const bool failed = server.run_moderation([](dc24h::adc::LoginHub&) { throw std::runtime_error("fixture"); });
    std::thread::id owner;
    const bool recovered = server.run_moderation([&](dc24h::adc::LoginHub&) { owner = std::this_thread::get_id(); });
    const auto expected = worker.get_id();
    server.request_stop();
    worker.join();
    if (error) { std::rethrow_exception(error); }
    require(!completed && elapsed >= 1s && !late_action, "Expired moderation request ran or returned too early");
    require(!failed && recovered && owner == expected, "Moderation did not recover on the reactor thread");
}

void cancel_moderation_before_draining(dc24h::logging::Logger& logger, bool reactor_failure) {
    FaultFixture fixture{.fault = Fault::moderation};
    dc24h::network::Options options;
    options.listeners = {{"127.0.0.1", 0}};
    dc24h::network::TcpServer server(logger, options);
    fixture.after_wait = [&](std::span<const epoll_event> events) {
        if (std::ranges::none_of(events, [](const epoll_event& event) { return event.data.u64 == 0; })) { return; }
        if (reactor_failure) { throw std::runtime_error("Moderation fixture reactor failure"); }
        server.request_stop();
    };

    std::promise<bool> completion;
    auto result = completion.get_future();
    bool cancelled_before_drain = false;
    bool action_run = false;
    std::exception_ptr error;
    auto worker = run_with_faults(server, fixture, error, [&] {
        // Real draining callbacks may wait for a worker's pending live request.
        cancelled_before_drain = result.wait_for(1s) == std::future_status::ready;
    });
    wait_for([&] { return fixture.waiting_for_moderation.load(); }, "Moderation fixture never entered epoll");
    std::jthread request([&] {
        completion.set_value(server.run_moderation([&](dc24h::adc::LoginHub&) { action_run = true; }));
    });
    request.join();
    server.request_stop();
    worker.join();
    bool expected_error = false;
    try { if (error) { std::rethrow_exception(error); } }
    catch (const std::runtime_error& failure) {
        expected_error = std::string_view(failure.what()) == "Moderation fixture reactor failure";
    }
    require(reactor_failure ? expected_error : !error, "Unexpected moderation fixture shutdown result");
    require(cancelled_before_drain && !result.get() && !action_run,
            "Shutdown entered the draining callback with a pending moderation request");
}

void fatal_admission_accounting(dc24h::logging::Logger& logger) {
    FaultFixture fixture{.fault = Fault::fatal_watch};
    dc24h::network::Options options;
    options.listeners = {{"127.0.0.1", 0}, {"127.0.0.1", 0}};
    dc24h::network::TcpServer server(logger, options);
    std::exception_ptr error;
    auto worker = run_with_faults(server, fixture, error);
    wait_for([&] { return server.listeners_ready(); }, "Fatal admission fixture never became ready");
    const LoopbackClient existing(fixture.addresses[0]);
    existing.negotiate();
    fixture.armed = true;
    const LoopbackClient rejected(fixture.addresses[0]);
    rejected.expect_closed();
    wait_for([&] { return !server.listeners_started(); }, "Fatal admission did not stop the reactor");
    worker.join();

    bool expected_error = false;
    try { if (error) { std::rethrow_exception(error); } }
    catch (const std::system_error& failure) { expected_error = failure.code().value() == EINVAL; }
    require(expected_error, "Fatal admission did not preserve the watch error");
    const auto stopped = server.statistics();
    require(stopped.active == 0 && stopped.accepted == 1 && stopped.closed == 1 && stopped.rejected == 1 &&
            stopped.sessions_created == 1 && stopped.sessions_completed == 1,
            "Fatal admission did not count the rejected socket separately from the admitted socket");
    existing.expect_closed();
}

void ipv6_prefix_quota(dc24h::logging::Logger& logger) {
    if (!ipv6_available()) { return; }
    FaultFixture fixture{.fault = Fault::none};
    dc24h::network::Options options;
    options.listeners = {{"::1", 0}, {"127.0.0.1", 0}};
    options.security.ipv6_64.pending = 1;
    dc24h::network::TcpServer server(logger, options);
    std::exception_ptr error;
    auto worker = run_with_faults(server, fixture, error);
    wait_for([&] { return server.listeners_ready(); }, "IPv6 fixture listeners never became ready");
    {
        const LoopbackClient first(fixture.addresses[0]);
        first.negotiate();
        const LoopbackClient second(fixture.addresses[0]);
        second.expect_closed();
        const LoopbackClient ipv4(fixture.addresses[1]);
        ipv4.negotiate();
        const auto snapshot = server.statistics();
        require(snapshot.accepted == 2 && snapshot.security_rejected == 1 &&
                snapshot.transport_security.tracked_ipv6_64 == 1, "IPv6 quota was applied to the wrong peers");
    }
    wait_for([&] { return server.statistics().active == 0; }, "IPv6 fixture did not release its slots");
    const LoopbackClient recovered(fixture.addresses[0]);
    recovered.negotiate();
    server.request_stop();
    worker.join();
    if (error) { std::rethrow_exception(error); }
}

void parser() {
    const auto v4 = dc24h::network::parse_endpoint("127.0.0.1:65535");
    require(v4.address == "127.0.0.1" && v4.port == 65535, "IPv4 parse failed");
    const auto v6 = dc24h::network::parse_endpoint("[::1]:0");
    require(v6.address == "::1" && v6.port == 0, "IPv6 parse failed");
    for (const auto* input : {"", "127.0.0.1", ":1", "localhost:1", "[::1]", "::1:1",
                              "[127.0.0.1]:1", "[::1]:65536", "127.0.0.1:-1",
                              "127.0.0.1:+1", "127.0.0.1:", "127.0.0.1:1x",
                              "127.0.0.1:999999999999999", "[::1]: 1", "[::1]:1:2"}) {
        invalid([&] { (void)dc24h::network::parse_endpoint(input); });
    }
}

void limits(dc24h::logging::Logger& logger) {
    using dc24h::network::Options;
    std::vector<Options> bad(12);
    bad[0].listeners.clear();
    bad[1].listeners.resize(17, {"127.0.0.1", 0});
    bad[2].max_connections = 0;
    bad[3].max_connections = 65536;
    bad[4].idle_timeout = std::chrono::seconds(-1);
    bad[5].idle_timeout = std::chrono::seconds(86401);
    bad[6].listeners = {{"not-an-address", 0}};
    bad[7].listeners = {{std::string("127.0.0.1\0junk", 14), 0}};
    bad[8].users.max_sessions=0;
    bad[9].users.max_sessions=65536;
    bad[10].users.max_users=0;
    bad[11].users.max_users=65536;
    for (const auto& options : bad) {
        invalid([&] { dc24h::network::TcpServer network(logger, options); });
    }
}

int option_value(int fd, int level, int name) {
    int value = 0;
    socklen_t size = sizeof(value);
    require(::getsockopt(fd, level, name, &value, &size) == 0 && size == sizeof(value), "getsockopt failed");
    return value;
}

void tcp_protection() {
    require(dc24h::network::listen_backlog == 128, "Listen backlog drifted");
    require(dc24h::network::socket_buffer_bytes == 65536, "Socket buffer drifted");
    require(dc24h::network::tcp_user_timeout == std::chrono::seconds(120), "TCP user timeout drifted");
    require(dc24h::network::default_idle_timeout == std::chrono::seconds(600), "Application idle default drifted");
    require(dc24h::network::read_buffer_bytes == 8192, "Read buffer drifted");
    require(!dc24h::network::protect_tcp_socket(-1, std::chrono::milliseconds(1000)), "Bad descriptor accepted");
    require(!dc24h::network::protect_tcp_socket(0, std::chrono::milliseconds(0)), "Zero timeout accepted");
    const int listener = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    require(listener >= 0, "Cannot create TCP listener");
    struct ListenerCleanup { int fd; ~ListenerCleanup() { ::close(fd); } } listener_cleanup{listener};
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    require(::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0, "Cannot bind TCP fixture");
    require(::listen(listener, dc24h::network::listen_backlog) == 0, "Cannot listen on TCP fixture");
    socklen_t size = sizeof(address);
    require(::getsockname(listener, reinterpret_cast<sockaddr*>(&address), &size) == 0, "Cannot read fixture port");
    const int client = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    require(client >= 0, "Cannot create TCP client");
    struct ClientCleanup { int fd; ~ClientCleanup() { ::close(fd); } } client_cleanup{client};
    require(::connect(client, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0, "Cannot connect TCP fixture");
    const int accepted = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
    require(accepted >= 0, "Cannot accept TCP fixture");
    struct AcceptedCleanup { int fd; ~AcceptedCleanup() { ::close(fd); } } accepted_cleanup{accepted};
    require(dc24h::network::protect_tcp_socket(accepted, std::chrono::milliseconds(1500)), "TCP protection failed");
    const int receive = option_value(accepted, SOL_SOCKET, SO_RCVBUF);
    const int send = option_value(accepted, SOL_SOCKET, SO_SNDBUF);
    require(receive >= dc24h::network::socket_buffer_bytes && receive <= dc24h::network::socket_buffer_bytes * 2,
            "Receive buffer outside the requested cap");
    require(send >= dc24h::network::socket_buffer_bytes && send <= dc24h::network::socket_buffer_bytes * 2,
            "Send buffer outside the requested cap");
    require(option_value(accepted, IPPROTO_TCP, TCP_USER_TIMEOUT) == 1500, "TCP user timeout was not applied");
}

void half_close_interest() {
    using dc24h::network::ClientInterest;
    ClientInterest interest;
    require(interest.mask(false, true) == (EPOLLOUT | EPOLLRDHUP), "First FIN must still be observed in write phases");
    require(ClientInterest::ready(EPOLLRDHUP, false), "RDHUP alone must drive a TLS WANT_READ");
    require(!ClientInterest::ready(EPOLLRDHUP, true), "RDHUP alone cannot satisfy a TLS WANT_WRITE");
    require(ClientInterest::ready(EPOLLHUP, false), "HUP must allow reads to drain before closing");
    require(!ClientInterest::ready(EPOLLHUP, true), "HUP alone cannot satisfy a TLS WANT_WRITE");
    std::array<int, 2> peers{};
    require(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, peers.data()) == 0, "Cannot create FIN fixture");
    struct ClosePair { std::array<int, 2> sockets; ~ClosePair() { for (const int fd : sockets) { ::close(fd); } } } close_pair{peers};
    const int epoll = ::epoll_create1(EPOLL_CLOEXEC);
    require(epoll >= 0, "Cannot create FIN epoll fixture");
    struct CloseEpoll { int fd; ~CloseEpoll() { ::close(fd); } } close_epoll{epoll};
    epoll_event event{};
    event.events = interest.mask(false, false);
    require(::epoll_ctl(epoll, EPOLL_CTL_ADD, peers[0], &event) == 0, "Cannot register FIN fixture");
    char byte = 'x';
    require(::send(peers[1], &byte, 1, MSG_NOSIGNAL) == 1 && ::shutdown(peers[1], SHUT_WR) == 0, "Cannot deliver FIN fixture input");
    for (int wait = 0; wait < 2; ++wait) {
        require(::epoll_wait(epoll, &event, 1, 0) == 1 && event.events == EPOLLRDHUP, "RDHUP did not persist across waits");
    }
    interest.observe(event.events);
    require(interest.mask(false, true) == EPOLLOUT, "Terminal write still wakes on a persistent RDHUP");
    require(interest.mask(true, false) == EPOLLIN, "Unconsumed data before FIN still requires read readiness");
    event.events = interest.mask(false, false);
    require(::epoll_ctl(epoll, EPOLL_CTL_MOD, peers[0], &event) == 0 && ::epoll_wait(epoll, &event, 1, 0) == 0,
            "Write-only state still wakes on the observed FIN");
    event.events = interest.mask(true, false);
    require(::epoll_ctl(epoll, EPOLL_CTL_MOD, peers[0], &event) == 0 && ::epoll_wait(epoll, &event, 1, 0) == 1 &&
            event.events == EPOLLIN && ::recv(peers[0], &byte, 1, 0) == 1 && byte == 'x' && ::recv(peers[0], &byte, 1, 0) == 0,
            "Removing RDHUP suppressed data or EOF");
}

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
