#include "hub.hpp"
#include "deadlines.hpp"
#include "dc24h/api/server.hpp"
#include "../../network/connection_diagnostics.hpp"
#include "../../network/endpoint.hpp"
#include "../../network/maxmind_location.hpp"
#include "../../operations/stage4/maxminddb.hpp"
#ifdef DC24H_WINDOWS_DATABASE
#include "owner_commands.hpp"
#include "policy.hpp"
#include "private_pipe.hpp"
#include "stage4_live_routes.hpp"
#include "stage4_pipe.hpp"
#include "dc24h/admin/moderation_worker.hpp"
#include "dc24h/api/accounts.hpp"
#include "dc24h/api/http.hpp"
#include <openssl/rand.h>
#endif
#include "dc24h/platform/inet.hpp"
#include "dc24h/platform/windows.hpp"
#include "dc24h/adcs/tls.hpp"
#include "dc24h/hublist/registration.hpp"

#include <openssl/crypto.h>
#include <psapi.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <map>
#include <new>
#include <utility>

namespace dc24h::windows {
namespace {
using namespace std::chrono_literals;
using Clock = security::Clock;
using Id = adc::LoginHub::Id;
using Io = adcs::IoStatus;
using Event = logging::ConnectionEvent;
using Cause = users::CloseCause;

struct ClearInput {
    char* data;
    std::size_t size;
    ~ClearInput() { OPENSSL_cleanse(data, size); }
};

struct Socket {
    SOCKET value{INVALID_SOCKET};
    explicit Socket(SOCKET s) : value(s) {}
    Socket(Socket&& other) noexcept : value(std::exchange(other.value, INVALID_SOCKET)) {}
    ~Socket() { close(); }
    void close() noexcept {
        if (value != INVALID_SOCKET) { closesocket(std::exchange(value, INVALID_SOCKET)); }
    }
};

Socket listen_on(const network::Endpoint& endpoint, bool secure, logging::Logger& logger) {
    network::tcp_detail::SocketLength length{};
    const auto address = network::tcp_detail::socket_address(endpoint, length);
    const auto fail = [&](std::string_view operation) {
        const auto error = WSAGetLastError();
        const auto text = network::tcp_detail::format_endpoint(endpoint.address, endpoint.port);
        network::log_listener_failure(logger, text, secure, operation, error);
        throw std::runtime_error(std::string(operation) + (secure ? " ADCS " : " ADC ") + text +
                                 " (Winsock " + std::to_string(error) + ')');
    };
    const auto family = address.ss_family;
    Socket socket(WSASocketW(family, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
    if (socket.value == INVALID_SOCKET) { fail("create TCP listener"); }
    const BOOL enabled = TRUE;
    if (family == AF_INET6 && setsockopt(socket.value, IPPROTO_IPV6, IPV6_V6ONLY,
                                        reinterpret_cast<const char*>(&enabled), sizeof enabled)) {
        fail("set IPV6_V6ONLY on TCP listener");
    }
    if (setsockopt(socket.value, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   reinterpret_cast<const char*>(&enabled), sizeof enabled)) {
        fail("set SO_EXCLUSIVEADDRUSE on TCP listener");
    }
    u_long nonblocking = 1;
    if (ioctlsocket(socket.value, FIONBIO, &nonblocking)) { fail("set nonblocking TCP listener"); }
    if (bind(socket.value, reinterpret_cast<const sockaddr*>(&address), length)) { fail("bind TCP listener"); }
    if (listen(socket.value, network::listen_backlog)) { fail("listen on TCP socket"); }
    return socket;
}

int protect_client_socket(SOCKET socket) noexcept {
#ifdef TCP_MAXRT
    constexpr int tcp_maxrt_option = TCP_MAXRT;
#else
    constexpr int tcp_maxrt_option = 5; // Windows SDK ws2ipdef.h, absent in older MinGW headers.
#endif
    if (!SetHandleInformation(reinterpret_cast<HANDLE>(socket), HANDLE_FLAG_INHERIT, 0)) {
        return static_cast<int>(GetLastError());
    }
    const int buffer = network::socket_buffer_bytes;
    const auto timeout = static_cast<DWORD>(network::tcp_user_timeout.count());
    if (setsockopt(socket, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&buffer), sizeof buffer) ||
        setsockopt(socket, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&buffer), sizeof buffer) ||
        setsockopt(socket, IPPROTO_TCP, tcp_maxrt_option, reinterpret_cast<const char*>(&timeout), sizeof timeout)) {
        return WSAGetLastError();
    }
    return 0;
}

std::string local_endpoint(SOCKET socket) {
    sockaddr_storage address{};
    int length = sizeof address;
    if (getsockname(socket, reinterpret_cast<sockaddr*>(&address), &length)) { return {}; }
    char host[INET6_ADDRSTRLEN]{}, port[6]{};
    if (getnameinfo(reinterpret_cast<const sockaddr*>(&address), length, host, sizeof host,
                    port, sizeof port, NI_NUMERICHOST | NI_NUMERICSERV)) { return {}; }
    if (address.ss_family == AF_INET6) { return std::string("[") + host + "]:" + port; }
    return std::string(host) + ':' + port;
}

struct Peer {
    Socket socket;
    std::string ip;
    unsigned port;
    std::string endpoint;
    std::optional<adcs::Connection> tls;
    bool handshake{}, negotiating{true}, notify_queued{}, notify_received{}, security_counted{};
    OVERLAPPED rx{}, tx{};
    bool reading{}, writing{};
    std::array<char, network::read_buffer_bytes> input{};
    std::size_t received{}, sent{}, commit{};
    std::string wire;
    Clock::time_point accepted, last, received_at{}, output_deadline{Clock::time_point::max()};
    std::optional<Clock::time_point> eof, notify_sent_at;
    bool eof_pending{}, read_after_notify{};
    bool tcp_send_closed{};
    std::optional<Cause> failure;
    std::optional<Event> diagnostic_event;
    adcs::IoResult tls_error{Io::complete};
    int socket_error{};
    adc::StreamDecoder decoder;
    security::TokenBucket bytes;
    security::NegotiationBudget login;
    security::FrameLimiter frames;
    security::FrameDeadline partial;
    std::uint64_t invalid{}, keepalives{}, received_frames{}, sent_frames{}, account_id{};
    std::uint64_t received_bytes{}, sent_bytes{}, wire_received{}, wire_sent{}, handshake_calls{};

    Peer(Socket socket, std::string ip, unsigned port, std::string endpoint, Clock::time_point now,
         const security::Limits& limits, const adcs::Context* context)
        : socket(std::move(socket)), ip(std::move(ip)), port(port), endpoint(std::move(endpoint)), handshake(context != nullptr),
          accepted(now), last(now), bytes(limits.input_per_connection),
          login(limits.max_login_bytes, limits.max_login_frames),
          frames(limits.max_frames_per_second, limits.frame_burst) {
        if (context) { tls.emplace(*context); }
    }
    ~Peer() { OPENSSL_cleanse(input.data(), input.size()); }

    bool alive() const { return socket.value != INVALID_SOCKET; }
    bool fail(Cause cause, int error = 0) noexcept {
        failure = cause;
        socket_error = error;
        return false;
    }
    bool drain_tls_output() {
        if (tls->drain(wire)) { return true; }
        tls_error = {Io::error, 0, 0, 0, adcs::IoError::internal};
        return false;
    }
    bool receive() {
        rx = {};
        DWORD flags{};
        WSABUF buffer{static_cast<ULONG>(input.size()), input.data()};
        const auto result = WSARecv(socket.value, &buffer, 1, nullptr, &flags, &rx, nullptr);
        const auto error = result == 0 ? 0 : WSAGetLastError();
        reading = error == 0 || error == WSA_IO_PENDING;
        return reading || fail(Cause::tcp_read_error, error);
    }
    bool send() {
        tx = {};
        WSABUF buffer{static_cast<ULONG>(wire.size() - sent), wire.data() + sent};
        const auto result = WSASend(socket.value, &buffer, 1, nullptr, 0, &tx, nullptr);
        const auto error = result == 0 ? 0 : WSAGetLastError();
        writing = error == 0 || error == WSA_IO_PENDING;
        return writing || fail(Cause::write_error, error);
    }
};

struct Totals {
    std::uint64_t accepted{}, rejected{}, closed{}, frames{}, handshakes{}, received{}, sent{}, security_closed{};
    std::uint64_t security_rejected{}, accept_pauses{};
    std::uint64_t reactor_samples{}, reactor_last_ms{}, reactor_max_ms{};
    security::TransportStatistics transport{};
    std::size_t peak{};
};

struct Listener {
    Socket socket;
    bool secure;
};

std::uint64_t time_ms(FILETIME time) noexcept {
    return ((std::uint64_t{time.dwHighDateTime} << 32) | time.dwLowDateTime) / 10'000;
}

adc::LoginLimits with_location(adc::LoginLimits login, network::MaxMindLocation& maxmind,
    std::shared_ptr<admin::LiveHubCommands> owner_commands, const hub::Profile& profile) {
    login.locate_user = [&maxmind](const std::string& address) { return maxmind.lookup(address); };
    login.hub_commands = std::move(owner_commands);
    login.hub_profile = profile;
    return login;
}

#ifdef DC24H_WINDOWS_DATABASE
class LiveModerationCall final {
public:
    bool request(std::function<void(adc::LoginHub&)> action, std::stop_token stop) {
        std::unique_lock lock(mutex_);
        if (job_ || stop.stop_requested()) { return false; }
        const auto deadline = Clock::now() + 1500ms;
        job_.emplace(Job{std::move(action), deadline, {}});
        // Clear the slot under the same lock used for execution.
        struct ClearJob { std::optional<Job>& job; ~ClearJob() { job.reset(); } } clear{job_};
        const auto done = changed_.wait_until(lock, stop, deadline, [&] { return job_->result.has_value(); });
        return done && *job_->result;
    }

    void apply(adc::LoginHub& hub, std::stop_token stop) {
        std::lock_guard lock(mutex_);
        const auto now = Clock::now();
        if (job_ && !job_->result && !stop.stop_requested() && now < job_->deadline) {
            try { job_->action(hub); job_->result = true; }
            catch (...) { job_->result = false; }
            changed_.notify_one();
        }
    }

private:
    struct Job {
        std::function<void(adc::LoginHub&)> action;
        Clock::time_point deadline;
        std::optional<bool> result;
    };
    std::mutex mutex_;
    std::condition_variable_any changed_;
    std::optional<Job> job_;
};
#endif

class Reactor {
    const Settings& settings;
    const security::Limits& limits;
    logging::Logger& logger;
    Handle port{CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1)};
    std::shared_ptr<const adcs::Context> context;
    std::vector<Listener> listeners;
    std::size_t next_listener{};
    Clock::time_point accept_cooldown{};
    users::CapacityAdmission admission_capacity;
    network::MaxMindLocation maxmind;
    std::shared_ptr<admin::LiveHubCommands> owner_commands;
    std::shared_ptr<const hub::Profile> active_profile;
    adc::LoginHub hub;
    std::shared_ptr<const hublist::Settings> active_hublist;
    std::shared_ptr<const network::LiveSettings> active_preferences;
    std::chrono::seconds idle_timeout;
    security::PeerLimiter limiter;
    security::TokenBucket attempts, starts, work;
    std::map<Id, Peer> peers;
    users::SessionIds session_ids;
    Totals counts;
    bans::RefreshStatistics ban_refresh;
    std::optional<api::DatabaseObservation> database_observation;
    api::PolicyRefreshObservation account_refresh;
    bool draining{};
    bool accept_rate_paused{};
    std::optional<Clock::time_point> shutdown_started;
    const std::size_t connection_limit;
    std::uint64_t published_presence{};
    std::optional<std::pair<Clock::time_point, std::uint64_t>> previous_cpu;
    Clock::time_point started{Clock::now()};
public:
    Reactor(const Settings& s, logging::Logger& sink, std::stop_token stop)
        : settings(s), limits(s.limits), logger(sink), maxmind(s.maxmind_directory),
          owner_commands(s.database.enabled && s.login.authentication ? std::make_shared<admin::LiveHubCommands>() : nullptr),
          active_profile(s.editable_profile ? s.editable_profile->get() : std::make_shared<const hub::Profile>(s.login.hub_profile)),
          hub(with_location(s.login, maxmind, owner_commands, *active_profile), &sink),
          active_hublist(s.editable_hublist ? s.editable_hublist->get() : s.login.hublist),
          idle_timeout(s.idle_timeout),
          limiter(limits, std::min(s.login.connections, hub.sessions().capacity())),
          attempts(limits.accept_attempts), starts(limits.tls_starts), work(limits.parser_work),
          connection_limit(std::min(s.login.connections, hub.sessions().capacity())) {
        if (!port) { throw std::runtime_error("Cannot create IOCP"); }
        if (s.adc_listeners.empty() && s.adcs_listeners.empty()) {
            throw std::invalid_argument("Configure at least one ADC or ADCS listener");
        }
        if (!s.adcs_listeners.empty()) {
            context = std::make_shared<const adcs::Context>(s.certificate, s.private_key, s.tls_reload_hostname, stop);
        }
        for (const auto& endpoint : s.adc_listeners) { listeners.push_back({listen_on(endpoint, false, logger), false}); }
        for (const auto& endpoint : s.adcs_listeners) { listeners.push_back({listen_on(endpoint, true, logger), true}); }
    }

    ~Reactor() {
        // A cancelled operation can still deliver a completion. Keep all buffers
        // and OVERLAPPED records alive until Windows has returned ownership.
        for (auto& [id, peer] : peers) { peer.socket.close(); }
        while (std::any_of(peers.begin(), peers.end(), [](const auto& entry) {
            return entry.second.reading || entry.second.writing;
        })) { complete(INFINITE); }
    }

    std::optional<RestartRequest> serve(std::stop_token outer_stop, const std::function<void()>& ready,
        const ReadSettings& read_settings) {
        std::stop_source lifecycle;
        const std::stop_callback stop_cycle(outer_stop, [&] { lifecycle.request_stop(); });
        const auto stop = lifecycle.get_token();
#ifdef DC24H_WINDOWS_DATABASE
        PolicyUpdates changes(settings, logger);
        std::jthread moderation;
        if (settings.login.moderation) {
            moderation = admin::start_moderation(settings.database, settings.login.moderation, settings.login.roles,
                [&](std::string_view message) noexcept { logger.warning(message); });
        }
        apply_policy_updates(changes);
#endif
        stage4::maxmind::Databases geoip(settings.maxmind_directory);
        Status status;
        status.instance_id = api::make_status_instance_id();
        status.profile = settings.editable_profile;
        if (!settings.gateway_token.empty()) {
            status.maxmind_status = [&] { return geoip.metadata_status().dump(); };
        }
        if (std::atomic_load(&context)) {
            status.reload_tls = [&] {
                auto next = std::make_shared<const adcs::Context>(settings.certificate, settings.private_key,
                    settings.tls_reload_hostname, stop);
                if (stop.stop_requested()) { return false; }
                std::atomic_store(&context, std::move(next));
                return true;
            };
        }
        publish(status);
        std::unique_ptr<hublist::Registrar> registrar;
        if ((settings.editable_hublist && settings.editable_hublist->editable()) || (active_hublist && active_hublist->registers())) {
            registrar = std::make_unique<hublist::Registrar>([this, initial = active_hublist] {
                    return settings.editable_hublist ? settings.editable_hublist->get() : initial;
                }, [this, initial = active_profile] {
                    return settings.editable_profile ? settings.editable_profile->get() : initial;
                }, [&](const auto& requested) {
                    std::lock_guard lock(status.mutex);
                    return requested == status.sampled_hublist ? std::optional{status.hublist_statistics} : std::nullopt;
                }, [&] {
                    std::lock_guard lock(status.mutex);
                    return status.ready && !stop.stop_requested();
                }, [&](std::size_t attempt, std::string_view outcome) {
                    logger.event_json(logging::JsonCategory::hub, "hublist_registration", {
                        {"attempt", attempt}, {"outcome", outcome},
                    });
                });
        }
#ifdef DC24H_WINDOWS_DATABASE
        LiveModerationCall live_kick;
        std::jthread live_api;
        // On reactor failure, wake an outstanding moderation handoff before
        // joining its pipe worker, which is waiting on the hub lifecycle.
        struct StopLiveRequests {
            std::stop_source& lifecycle;
            ~StopLiveRequests() { lifecycle.request_stop(); }
        } stop_live_requests{lifecycle};
        if (!settings.live_token.empty()) {
            status.moderation_instance = settings.login.moderation
                ? settings.login.moderation->instance() : admin::make_moderation_instance();
            live_api = start_stage4_live_api(settings.live_token, live_principals(),
                live_handler(registrar.get(), live_kick, status, stop));
        }
        OwnerCommandUpdates owner_updates;
        auto owner_worker = start_owner_commands(settings, owner_commands, read_settings, owner_updates, logger, stop);
#else
        (void)read_settings;
#endif
        auto api = start_api(settings.api_token, status);
        auto gateway = start_gateway_monitoring(settings.gateway_token, status);
        auto remote = start_remote_monitoring(settings.remote_token, status);
        ready();
        logger.info("Core running");
        for (const auto& listener : listeners) {
            const auto address = local_endpoint(listener.socket.value);
            if (!address.empty()) { network::log_listener_ready(logger, address, listener.secure); }
        }
        logger.event_json(logging::JsonCategory::hub, "hub_ready");
        auto next_status = started;
        while (!stop.stop_requested()) {
            const auto iteration_started = Clock::now();
#ifdef DC24H_WINDOWS_DATABASE
            if (hub.poll_hub_commands()) { break; }
#endif
            update_live_settings();
#ifdef DC24H_WINDOWS_DATABASE
            apply_policy_updates(changes);
            hub.expire_ip_exceptions();
            hub.poll_moderation();
            live_kick.apply(hub, stop);
            if (auto preferences = std::atomic_load(&owner_updates.preferences); preferences && preferences != active_preferences) {
                hub.update_chat(preferences->chat_policy, preferences->welcome, preferences->motd);
                idle_timeout = preferences->idle_timeout;
                active_preferences = std::move(preferences);
            }
#endif
            hub.poll_command_bot();
            const auto tls = std::atomic_load(&context);
            if (accept_cooldown != Clock::time_point{} && Clock::now() >= accept_cooldown) {
                accept_cooldown = {};
                admission_capacity.paused.reset();
                logger.event_json(logging::JsonCategory::hub, "listeners_resumed");
            }
            int remaining_accepts = 64;
            for (std::size_t count = 0; count < listeners.size() && remaining_accepts > 0; ++count) {
                const auto& listener = listeners[(next_listener + count) % listeners.size()];
                accept_clients(listener.socket.value, listener.secure ? tls.get() : nullptr, remaining_accepts);
            }
            next_listener = (next_listener + 1) % listeners.size();
            const auto now = Clock::now();
            const bool rate_limited = !attempts.available(now);
            if (rate_limited && !accept_rate_paused) {
                ++counts.transport.accept_rate_pauses;
                ++counts.accept_pauses;
            }
            accept_rate_paused = rate_limited;
            hub.expire_searches(now);
            advance_peers();
            counts.reactor_last_ms = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - iteration_started).count());
            counts.reactor_max_ms = std::max(counts.reactor_max_ms, counts.reactor_last_ms);
            ++counts.reactor_samples;
            if (now >= next_status) {
                limiter.expire_history(now);
                publish(status);
                next_status = now + 100ms;
            }
            // Bound accept/deadline/SCM latency even when no read completes.
            for (int i = 0; i < 64 && complete(i ? 0 : 20); ++i) {}
        }
        {
            std::lock_guard lock(status.mutex);
            status.ready = false;
        }
        lifecycle.request_stop();
#ifdef DC24H_WINDOWS_DATABASE
        live_api.request_stop();
#endif
        draining = true;
        for (auto& listener : listeners) { listener.socket.close(); }
        const auto stopped = Clock::now();
        shutdown_started = stopped;
        for (auto& [id, peer] : peers) {
            if (peer.alive()) { hub.close(id, adc::CloseReason::shutdown, stopped); }
        }
        const auto deadline = stopped + 2s;
        while (!peers.empty() && Clock::now() < deadline) {
            advance_peers();
            if (!peers.empty()) {
                for (int count = 0; count < 64 && complete(count ? 0 : 20); ++count) {}
            }
        }
        for (auto& [id, peer] : peers) {
            if (peer.alive()) { disconnect(id, peer); }
        }
#ifdef DC24H_WINDOWS_DATABASE
        if (owner_worker.joinable()) { owner_worker.join(); }
        if (owner_updates.restart) { owner_updates.restart->fallback_preferences = active_preferences; }
        return std::move(owner_updates.restart);
#else
        return {};
#endif
    }

private:
#ifdef DC24H_WINDOWS_DATABASE
    void apply_policy_updates(PolicyUpdates& changes) {
        const auto snapshot = changes.apply(hub);
        ban_refresh = snapshot.bans;
        database_observation = snapshot.database_observation;
        account_refresh = snapshot.account_refresh;
    }
#endif

    void advance_peers() {
        for (auto it = peers.begin(); it != peers.end();) {
            auto& [id, peer] = *it;
            if (peer.alive() && (!check_deadline(id, peer, Clock::now()) || !advance(id, peer))) {
                disconnect(id, peer);
            }
            if (!peer.alive() && !peer.reading && !peer.writing) { it = peers.erase(it); }
            else { ++it; }
        }
    }

    void pause_accepting(std::string_view reason, int error) {
        accept_cooldown = Clock::now() + 1s;
        admission_capacity.pause(error == WSAEMFILE ? users::AdmissionPause::descriptors : users::AdmissionPause::resources);
        logger.event_json(logging::JsonCategory::hub, "listeners_paused", {
            {"reason", reason}, {"socket_error", static_cast<unsigned>(error)}, {"accept_pauses", ++counts.accept_pauses},
        });
    }

    void accept_clients(SOCKET listener, const adcs::Context* tls, int& remaining) {
        if (listener == INVALID_SOCKET || Clock::now() < accept_cooldown) { return; }
        for (int i = 0; i < 16 && remaining > 0 && attempts.available(Clock::now()); ++i, --remaining) {
            sockaddr_storage address{};
            int length = sizeof address;
            Socket client(accept(listener, reinterpret_cast<sockaddr*>(&address), &length));
            if (client.value == INVALID_SOCKET) {
                const auto error = WSAGetLastError();
                if (error == WSAEWOULDBLOCK) { return; }
                if (error == WSAEMFILE || error == WSAENOBUFS) {
                    pause_accepting("accept_resource_limit", error);
                    return;
                }
                if (error == WSAECONNRESET || error == WSAECONNABORTED) {
                    (void)attempts.admit(Clock::now());
                    continue;
                }
                throw std::runtime_error("Windows accept failed");
            }
            const auto now = Clock::now();
            (void)attempts.admit(now);
            admit_client(client, address, tls, now);
            if (Clock::now() < accept_cooldown) { return; }
        }
    }

    void admit_client(Socket& client, const sockaddr_storage& address, const adcs::Context* tls, Clock::time_point now) {
        using Admission = security::PeerLimiter::Admission;
        const auto family = address.ss_family;
        const auto& ipv4 = reinterpret_cast<const sockaddr_in&>(address);
        const auto& ipv6 = reinterpret_cast<const sockaddr_in6&>(address);
        const void* bytes = family == AF_INET ? static_cast<const void*>(&ipv4.sin_addr) : &ipv6.sin6_addr;
        char ip[INET6_ADDRSTRLEN]{};
        const unsigned remote_port = ntohs(family == AF_INET ? ipv4.sin_port : ipv6.sin6_port);
        const std::string_view prefix(static_cast<const char*>(bytes), family == AF_INET6 ? 8 : 0);
        std::string endpoint;
        const auto reject = [&](std::string_view reason, int error = 0) noexcept {
            ++counts.rejected;
            if (!logger.connection_json_enabled()) { return; }
            logging::ConnectionDetails details{};
            details.secure = tls != nullptr;
            details.peer_ip = ip;
            details.peer_port = remote_port;
            details.local_endpoint = endpoint;
            details.socket_error = error;
            logger.connection_json(reason, details);
        };
        try {
            if (logger.connection_json_enabled()) { endpoint = local_endpoint(client.value); }
            if (!inet_ntop(family, bytes, ip, sizeof ip)) {
                reject("invalid_peer_address", WSAGetLastError());
                return;
            }
            if (peers.size() >= connection_limit) {
                const bool connections_full = connection_limit == settings.login.connections;
                using Gate = users::CapacityDenialTracker::Gate;
                hub.note_capacity_denial(connections_full ? Gate::connection : Gate::session, now);
                reject(connections_full ? "connection_limit" : "session_limit");
                return;
            }
            const auto banned = hub.admission_ip_banned(ip, tls != nullptr);
            hub.observe_ip_admission(ip, banned);
            if (banned) { ++counts.security_rejected; reject("ip_banned"); return; }
            if (tls && !starts.available(now)) {
                ++counts.transport.tls_rate_rejected;
                ++counts.security_rejected;
                reject("tls_start_rate");
                return;
            }
            const std::string peer_ip(ip);
            const auto [admission, shared_limit] = limiter.admit_with_details(peer_ip, now, tls != nullptr, prefix);
            if (admission != Admission::accepted) {
                using Gate = users::CapacityDenialTracker::Gate;
                ++counts.security_rejected;
                if (shared_limit) {
                    hub.note_capacity_denial(admission == Admission::tls_handshake_limit ? Gate::tls_handshake : Gate::pending_login,
                                             now);
                }
                if (admission == Admission::history_full) {
                    ++counts.transport.history_rejected;
                    reject("admission_history_full");
                } else if (admission == Admission::tls_handshake_limit) {
                    reject("tls_handshake_limit");
                } else {
                    reject("admission_quota");
                }
                return;
            }
            struct Reservation {
                security::PeerLimiter& limiter;
                const std::string& ip;
                bool secure;
                bool committed{};
                ~Reservation() { if (!committed) { limiter.cancel_admission(ip, secure); } }
            } reservation{limiter, peer_ip, tls != nullptr};
            const auto allocated = session_ids.acquire();
            if (!allocated) { reject("session_id_limit"); return; }
            const auto id = allocated->value();
            if (const auto error = protect_client_socket(client.value)) {
                reject("tcp_protection_failed", error);
                return;
            }
            if (!CreateIoCompletionPort(reinterpret_cast<HANDLE>(client.value), port.get(), id, 0)) {
                const auto error = static_cast<int>(GetLastError());
                reject("iocp_registration_failed", error);
                if (error == ERROR_NO_SYSTEM_RESOURCES || error == ERROR_NOT_ENOUGH_MEMORY || error == ERROR_OUTOFMEMORY) {
                    pause_accepting("iocp_resource_limit", error);
                }
                return;
            }
            if (tls) { (void)starts.admit(now); }
            auto admitted = peers.end();
            try {
                admitted = peers.try_emplace(id, std::move(client), peer_ip, remote_port, endpoint, now, limits, tls).first;
            } catch (const std::runtime_error&) {
                reject("tls_initialization_failed");
                return;
            }
            try {
                hub.connect(id, ip, tls ? users::Transport::adcs : users::Transport::adc, now);
            } catch (...) {
                peers.erase(admitted);
                throw;
            }
            reservation.committed = true;
            log_connection(Event::accepted, id, admitted->second);
            ++counts.accepted;
            counts.peak = std::max(counts.peak, std::size_t(counts.accepted - counts.closed));
        } catch (const std::bad_alloc&) {
            reject("admission_allocation", ERROR_NOT_ENOUGH_MEMORY);
            pause_accepting("admission_allocation", ERROR_NOT_ENOUGH_MEMORY);
        }
    }

    void disconnect(Id id, Peer& peer) {
        const auto session_cause = hub.session_model(id).terminal_cause();
        // After the final TCP reply has drained, retain the ADC close cause.
        const auto cause = peer.failure && !peer.tcp_send_closed ? *peer.failure : session_cause.value_or(Cause::peer_closed);
        if (session_cause == Cause::output_limit || session_cause == Cause::authentication_limit) {
            count_security_close(peer);
        }
        const auto remaining = peer.decoder.buffered_bytes();
        if (const auto error = peer.decoder.finish()) { log_invalid(id, peer, remaining, *error); }
        log_connection(peer.diagnostic_event.value_or(network::connection_event(cause)), id, peer, cause);
        peer.socket.close();
        if (peer.handshake) { limiter.release_tls_handshake(peer.ip); }
        limiter.release(peer.ip, peer.negotiating);
        hub.disconnect(id, !draining && cause != Cause::shutdown, cause, Clock::now());
        ++counts.closed;
    }

    void log_connection(Event event, Id id, const Peer& peer, std::optional<Cause> cause = {}) noexcept {
        logger.connection(event, id, peer.tls.has_value());
        log_peer(logging::connection_event_name(event), id, peer, cause);
    }

    void log_peer(std::string_view event, Id id, const Peer& peer, std::optional<Cause> cause = {}) noexcept {
        if (!logger.connection_json_enabled()) { return; }
        try {
            logging::ConnectionDetails details{};
            details.id = id;
            details.secure = peer.tls.has_value();
            details.peer_ip = peer.ip;
            details.peer_port = peer.port;
            details.local_endpoint = peer.endpoint;
            details.tls_ready = details.secure && !peer.handshake;
            details.tls_close_notify_sent = peer.notify_sent_at.has_value();
            details.tls_close_notify_received = peer.notify_received;
            details.account_id = peer.account_id;
            details.received_bytes = peer.received_bytes;
            details.sent_bytes = peer.sent_bytes;
            details.transport_received_bytes = peer.wire_received;
            details.transport_sent_bytes = peer.wire_sent;
            details.received_frames = peer.received_frames;
            details.sent_frames = peer.sent_frames;
            details.invalid_frames = peer.invalid;
            details.keepalives = peer.keepalives;
            details.socket_error = peer.socket_error;
            if (peer.tls) {
                details.tls_handshake_calls = peer.handshake_calls;
                details.tls_state = peer.tls->handshake_state();
                details.tls_version = peer.tls->negotiated_version();
                details.tls_cipher = peer.tls->negotiated_cipher();
                details.tls_error = peer.tls_error.ssl_error;
                details.tls_reason = peer.tls_error.openssl_error;
                details.tls_error_kind = adcs::error_name(peer.tls_error.kind);
                if (cause == Cause::handshake_timeout) {
                    details.tls_timeout_stage = peer.wire_received == 0 ? "no_tls_bytes_read" : "handshake_incomplete";
                }
            }
            network::add_session_diagnostics(details, hub, id, cause);
            logger.connection_json(event, details);
        } catch (...) { /* Diagnostics must not interrupt IOCP cleanup. */ }
    }

    bool complete(DWORD timeout) {
        DWORD size{};
        ULONG_PTR id{};
        OVERLAPPED* operation{};
        const bool ok = GetQueuedCompletionStatus(port.get(), &size, &id, &operation, timeout);
        const auto error = ok ? 0 : static_cast<int>(GetLastError());
        if (!operation) { return false; }
        auto& peer = peers.at(id);
        const bool read = operation == &peer.rx;
        (read ? peer.reading : peer.writing) = false;
        // Count completed I/O even if the session deadline or a close prevents
        // further ADC processing. An ADCS write counts its plaintext only once
        // every byte in the corresponding TLS output has completed.
        if (ok && read) {
            peer.wire_received += size;
            if (!peer.tls) {
                counts.received += size;
                peer.received_bytes += size;
            }
        } else if (ok) {
            peer.wire_sent += size;
            const bool frame_sent = peer.commit != 0 && size == peer.wire.size() - peer.sent;
            std::size_t application_bytes = size;
            if (peer.tls) { application_bytes = frame_sent ? peer.commit : 0; }
            counts.sent += application_bytes;
            peer.sent_bytes += application_bytes;
            if (frame_sent) { ++peer.sent_frames; }
        }
        if (!peer.alive()) { return true; }
        const auto now = Clock::now();
        // Check before consuming a completion that could publish login readiness.
        if (!check_deadline(id, peer, now)) { disconnect(id, peer); return true; }
        if (!ok || (!read && !size)) {
            peer.fail(read ? Cause::tcp_read_error : Cause::write_error, error);
            disconnect(id, peer);
        }
        else if (read) {
            peer.received = size;
            peer.received_at = now;
            if (!size) {
                peer.eof = now;
                peer.eof_pending = peer.tls.has_value();
            }
        } else {
            peer.sent += size;
            peer.output_deadline = now + limits.output_timeout;
            if (peer.sent == peer.wire.size()) {
                peer.wire.clear();
                peer.sent = 0;
                peer.output_deadline = Clock::time_point::max();
                // Commit protocol state only after the whole frame (including
                // its encrypted records) has completed, never at WSASend.
                if (peer.commit) {
                    if (!hub.must_close(id) && hub.consume(id, peer.commit, now)) {
                        peer.negotiating = false;
                        limiter.complete_login(peer.ip);
                        peer.account_id = hub.authenticated_account(id).value_or(0);
                        log_connection(Event::login_ready, id, peer);
                    }
                    if (hub.ready(id)) { peer.last = now; }
                    peer.commit = 0;
                }
                if (peer.notify_queued) {
                    peer.notify_queued = false;
                    peer.notify_sent_at = now;
                    peer.read_after_notify = true;
                }
            }
        }
        return true;
    }

    void count_security_close(Peer& peer) noexcept {
        if (!std::exchange(peer.security_counted, true)) { ++counts.security_closed; }
    }

    void begin_close(Id id, Peer& peer, adc::CloseReason reason, Clock::time_point now) {
        if (hub.closing(id)) { return; }
        hub.close(id, reason, now);
        log_peer("closing", id, peer);
    }

    bool check_deadline(Id id, Peer& peer, Clock::time_point now) {
        const auto& session = hub.session_model(id);
        const auto deadline = TransportDeadlines{peer.accepted, peer.last, peer.output_deadline, peer.partial.next(),
            session.timeline().closing, peer.eof, session.immediate(), peer.handshake, peer.negotiating}
            .expired(now, limits, idle_timeout);
        if (shutdown_started && peer.notify_sent_at && now >= std::max(*shutdown_started, *peer.notify_sent_at) + 250ms) {
            return false;
        }
        switch (deadline) {
        case Deadline::none: return true;
        case Deadline::immediate: return false;
        case Deadline::terminal:
            return (peer.notify_sent_at || peer.tcp_send_closed) ? false : peer.fail(Cause::close_timeout);
        case Deadline::handshake:
            count_security_close(peer);
            return peer.fail(Cause::handshake_timeout);
        case Deadline::output:
            count_security_close(peer);
            return peer.fail(Cause::output_timeout);
        case Deadline::partial:
            count_security_close(peer);
            begin_close(id, peer, adc::CloseReason::partial_frame_timeout, now);
            break;
        case Deadline::login:
            count_security_close(peer);
            begin_close(id, peer, adc::CloseReason::login_timeout, now);
            break;
        case Deadline::idle:
            begin_close(id, peer, adc::CloseReason::idle_timeout, now);
            break;
        }
        return !session.immediate();
    }

    void log_invalid(Id id, Peer& peer, std::size_t bytes, adc::ParseError error) noexcept {
        ++peer.invalid;
        network::log_adc_input(logger, "adc_invalid_frame", id, peer.tls.has_value(), bytes, adc::parse_error_name(error));
    }

    bool deny_input(Id id, Peer& peer, adc::CloseReason reason, std::string_view event,
                    std::size_t bytes, std::string_view detail) {
        network::log_adc_input(logger, event, id, peer.tls.has_value(), bytes, detail);
        (void)peer.decoder.finish();
        count_security_close(peer);
        begin_close(id, peer, reason, Clock::now());
        return !hub.session_model(id).immediate();
    }

    bool decode(Id id, Peer& peer, std::string_view input, Clock::time_point read_at) {
        if (!check_deadline(id, peer, Clock::now())) { return false; }
        if (hub.closing(id)) { return true; }
        peer.last = std::max(peer.last, read_at);
        const bool connection_credit = peer.bytes.admit(read_at, input.size());
        if (!connection_credit || !limiter.admit_bytes(peer.ip, input.size(), read_at)) {
            ++counts.transport.input_rate_closed;
            return deny_input(id, peer, adc::CloseReason::security_quota, "adc_input_dropped", input.size(),
                connection_credit ? "ip_input_byte_rate" : "connection_input_byte_rate");
        }
        while (!input.empty()) {
            peer.partial.observe(read_at, limits.partial_frame_timeout);
            const auto now = Clock::now();
            if (!check_deadline(id, peer, now)) { return false; }
            if (hub.closing(id)) { break; }
            const auto lf = input.find('\n');
            const auto body = input.substr(0, lf);
            const auto size = body.size() + peer.decoder.buffered_bytes();
            const bool end = lf != input.npos;
            const auto consumed = body.size() + (end ? 1 : 0);
            const auto frame_bytes = size + (end ? 1 : 0);
            if (peer.negotiating && !peer.login.admit_bytes(consumed)) {
                return deny_input(id, peer, adc::CloseReason::negotiation_limit, "adc_frame_dropped", consumed, "negotiation_byte_limit");
            }
            const bool oversized = size > adc::max_frame_bytes;
            if (!peer.decoder.discarding() && (end || oversized)) {
                if (!peer.frames.admit(now)) {
                    return deny_input(id, peer, adc::CloseReason::security_quota, "adc_frame_dropped", frame_bytes, "frame_quota");
                }
                if (peer.negotiating && !peer.login.admit_frame()) {
                    return deny_input(id, peer, adc::CloseReason::negotiation_limit, "adc_frame_dropped", frame_bytes, "negotiation_frame_limit");
                }
                const auto units = security::parser_work_units(oversized ? 0U : static_cast<std::uint32_t>(size));
                if (!work.admit(now, units)) {
                    ++counts.transport.parser_work_closed;
                    return deny_input(id, peer, adc::CloseReason::security_quota, "adc_frame_dropped", frame_bytes, "parser_work_budget");
                }
            }
            std::optional<adc::ParseResult> result;
            try { result = peer.decoder.feed_part(body, end); }
            catch (const std::bad_alloc&) {
                (void)peer.decoder.finish();
                peer.diagnostic_event = Event::adc_parser_allocation;
                return peer.fail(Cause::internal_error);
            }
            const adc::PrivateParameterGuard private_parameters(result ? std::get_if<adc::Message>(&*result) : nullptr);
            const auto decoded_at = Clock::now();
            if (!check_deadline(id, peer, decoded_at)) { return false; }
            if (hub.closing(id)) { break; }
            peer.partial.decoded(now, decoded_at, peer.decoder.in_progress(), peer.decoder.discarding(), limits.discard_timeout);
            input.remove_prefix(consumed);
            if (!result) { continue; }
            if (const auto* message = std::get_if<adc::Message>(&*result)) {
                ++counts.frames;
                ++peer.received_frames;
                if (hub.needs_identity_check(id, *message) && !limiter.identity_check(peer.ip, decoded_at)) {
                    return deny_input(id, peer, adc::CloseReason::identity_limit, "adc_frame_dropped", frame_bytes, "identity_limit");
                }
                const auto chat_event = hub.receive(id, *message, decoded_at, frame_bytes);
                if (hub.closing(id)) { log_peer("closing", id, peer); }
                if (chat_event) { logger.chat_event(*chat_event); }
            } else if (const auto* error = std::get_if<adc::ParseError>(&*result)) {
                log_invalid(id, peer, frame_bytes, *error);
                if (peer.invalid >= limits.max_invalid_frames) {
                    count_security_close(peer);
                    begin_close(id, peer, adc::CloseReason::security_quota, decoded_at);
                    break;
                }
            } else {
                ++peer.keepalives;
                network::log_adc_input(logger, "adc_keepalive", id, peer.tls.has_value(), frame_bytes);
            }
        }
        return true;
    }

    bool input(Id id, Peer& peer, bool terminal = false) {
        const auto size = std::exchange(peer.received, 0);
        const ClearInput clear_read{peer.input.data(), size};
        const std::string_view bytes(peer.input.data(), size);
        if (!peer.tls) { return decode(id, peer, bytes, peer.received_at); }
        if (std::exchange(peer.eof_pending, false)) { peer.tls->end_input(); }
        if (!bytes.empty() && !peer.tls->feed(bytes)) {
            peer.tls_error = {Io::error, 0, 0, 0, adcs::IoError::internal};
            return peer.fail(peer.handshake ? Cause::tls_handshake_failed : Cause::tls_read_error);
        }
        if (peer.handshake) {
            ++peer.handshake_calls;
            const auto result = peer.tls->handshake();
            if (result.status == Io::want_read) { return true; }
            const auto completed_at = Clock::now();
            if (!check_deadline(id, peer, completed_at)) { return false; }
            if (result.status != Io::complete) {
                peer.tls_error = result;
                return peer.fail(Cause::tls_handshake_failed, result.system_error);
            }
            peer.handshake = false;
            ++counts.handshakes;
            limiter.release_tls_handshake(peer.ip);
            hub.transport_ready(id, completed_at, peer.tls->negotiated_version());
            log_connection(Event::tls_ready, id, peer);
        }
        while (terminal || !hub.closing(id)) {
            std::array<char, network::read_buffer_bytes> clear{};
            if (!check_deadline(id, peer, Clock::now())) { return false; }
            const auto result = peer.tls->receive(clear.data(), clear.size());
            if (result.status == Io::want_read) { break; }
            if (result.status == Io::closed) {
                peer.notify_received = true;
                begin_close(id, peer, adc::CloseReason::tls_closed, Clock::now());
                break;
            }
            if (result.status != Io::complete) {
                peer.tls_error = result;
                if (terminal) { return false; }
                return peer.fail(Cause::tls_read_error, result.system_error);
            }
            const ClearInput clear_plaintext{clear.data(), result.bytes};
            peer.received_bytes += result.bytes;
            counts.received += result.bytes;
            if (!terminal && !decode(id, peer, {clear.data(), result.bytes}, peer.received_at)) { return false; }
        }
        return true;
    }

    bool drain_tcp(Peer& peer) {
        if (!peer.tcp_send_closed) {
            // Let Winsock deliver the final ADC reply before releasing the
            // socket. The existing close deadline bounds the wait for peer FIN.
            if (::shutdown(peer.socket.value, SD_SEND) == SOCKET_ERROR) {
                peer.socket_error = WSAGetLastError();
                return false;
            }
            peer.tcp_send_closed = true;
        }
        if (peer.received) {
            OPENSSL_cleanse(peer.input.data(), std::exchange(peer.received, 0));
        }
        return !peer.eof && (peer.reading || peer.receive());
    }

    bool advance(Id id, Peer& peer) try {
        if (peer.writing) { return true; }
        if (!peer.wire.empty()) { return peer.send(); } // Partial completion.
        if (peer.tcp_send_closed) { return drain_tcp(peer); }
        if (peer.notify_sent_at) {
            if (peer.notify_received) { return false; }
            if (std::exchange(peer.read_after_notify, false) || peer.received || peer.eof_pending) {
                if (!input(id, peer, true) || peer.notify_received) { return false; }
            }
            if (peer.eof) { return false; }
            return peer.reading || peer.receive();
        }
        if ((peer.received || peer.eof_pending) && !hub.closing(id)) {
            if (!input(id, peer) || !check_deadline(id, peer, Clock::now())) { return false; }
            if (peer.tls && !peer.drain_tls_output()) { return peer.fail(Cause::write_error); }
        }
        if (peer.wire.empty() && !peer.handshake) {
            const auto frame = hub.output_for_write(id);
            if (hub.session_model(id).immediate()) { return false; }
            if (!frame.empty()) {
                peer.commit = frame.size();
                if (peer.tls) {
                    const auto result = peer.tls->send(frame.data(), frame.size());
                    if (result.status != Io::complete || result.bytes != frame.size()) {
                        peer.tls_error = result;
                        return peer.fail(Cause::write_error, result.system_error);
                    }
                    if (!peer.drain_tls_output() || peer.wire.empty()) { return peer.fail(Cause::write_error); }
                } else { peer.wire.assign(frame); }
            }
        }
        if (peer.wire.empty() && hub.must_close(id)) {
            if (!peer.tls) { return drain_tcp(peer); }
            if (peer.handshake) { return false; }
            const auto result = peer.tls->send_close_notify();
            if (result.status != Io::complete && result.status != Io::closed) {
                peer.tls_error = result;
                return false;
            }
            peer.notify_received = peer.notify_received || result.status == Io::closed;
            if (!peer.drain_tls_output() || peer.wire.empty()) { return false; }
            peer.notify_queued = true;
        }
        if (!peer.wire.empty()) {
            const auto write_at = Clock::now();
            if (!check_deadline(id, peer, write_at)) { return false; }
            peer.output_deadline = write_at + limits.output_timeout;
            if (!peer.send()) { return false; }
        }
        if (peer.eof) { return peer.writing; }
        return hub.closing(id) || peer.reading || peer.receive();
    } catch (const std::bad_alloc&) {
        // Copying ADC output or draining TLS records can allocate.
        return peer.fail(Cause::internal_error);
    }

    void sample_process(api::Snapshot& snapshot, Clock::time_point now) {
        const auto process = GetCurrentProcess();
        FILETIME created{}, exited{}, kernel{}, user{};
        PROCESS_MEMORY_COUNTERS memory{};
        memory.cb = sizeof memory;
        if (!GetProcessTimes(process, &created, &exited, &kernel, &user) ||
            !K32GetProcessMemoryInfo(process, &memory, sizeof memory)) {
            previous_cpu.reset();
            return;
        }
        snapshot.process_available = true;
        snapshot.rss_bytes = memory.WorkingSetSize;
        snapshot.cpu_user_ms = time_ms(user);
        snapshot.cpu_system_ms = time_ms(kernel);
        const auto total = snapshot.cpu_user_ms + snapshot.cpu_system_ms;
        if (previous_cpu && now > previous_cpu->first && total >= previous_cpu->second) {
            snapshot.cpu_window_ms = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(now - previous_cpu->first).count());
            snapshot.cpu_delta_ms = total - previous_cpu->second;
        }
        previous_cpu = std::pair{now, total};
    }

#ifdef DC24H_WINDOWS_DATABASE
    PipeTokenPrincipals live_principals() const {
        const auto current = current_sid();
        if (settings.live_same_user) { return {current, {}}; }
        const auto authority = service_sid();
        if (authority.empty() || authority != current) { private_pipe::fail(); }
        return {authority, private_pipe::lookup_service_sid(L"NT SERVICE\\dc24h-stage4")};
    }

    api::AccountHandler live_handler(const hublist::Registrar* registrar, LiveModerationCall& kick, Status& status,
        std::stop_token stop) {
        auto options = settings.database;
        options.shutdown = stop;
        auto profile = settings.editable_profile ? api::hub_profile_handler(settings.editable_profile, options) : api::AccountHandler{};
        auto hublist = settings.editable_hublist ? api::hublist_handler(settings.editable_hublist, options, [registrar] {
            return registrar ? registrar->status() : nullptr;
        }) : api::AccountHandler{};
        auto moderation = api::stage4_kick_handler(options, status.moderation_instance,
            [&kick, stop](auto action) { return kick.request(std::move(action), stop); },
            [&status] {
                std::lock_guard lock(status.mutex);
                return status.ban_degraded;
            });
        return [profile = std::move(profile), hublist = std::move(hublist), moderation = std::move(moderation)]
            (const api::Request& request) {
            if (request.method != "POST") { return api::response(405, R"({"error":"method_not_allowed"})"); }
            if (const auto route = classify_stage4_live_route(request.target)) {
                switch (*route) {
                case Stage4LiveRoute::profile: if (profile) { return profile(request); } break;
                case Stage4LiveRoute::hublist: if (hublist) { return hublist(request); } break;
                case Stage4LiveRoute::kick: return moderation(request);
                }
            }
            return api::response(404, R"({"error":"not_found"})");
        };
    }
#endif

    void update_live_settings() {
        if (settings.editable_profile) {
            auto profile = settings.editable_profile->get();
            if (profile != active_profile) {
                hub.update_hub_profile(*profile);
                active_profile = std::move(profile);
            }
        }
        if (settings.editable_hublist) {
            auto updated = settings.editable_hublist->get();
            if (updated != active_hublist) {
                hub.update_hublist(updated);
                active_hublist = std::move(updated);
            }
        }
    }

    void publish(Status& status) {
        const auto now = Clock::now();
        const auto observed = std::chrono::system_clock::now();
        const auto users = hub.sessions().statistics();
        const auto& profile = *active_profile;
        api::Snapshot view;
        view.observed_unix_ms = std::chrono::duration_cast<std::chrono::milliseconds>(observed.time_since_epoch()).count();
        view.observed_at = now;
        view.core_running = true;
        const auto uptime = std::chrono::duration_cast<std::chrono::milliseconds>(now - started).count();
        view.observed_uptime_ms = static_cast<std::uint64_t>(uptime);
        view.uptime_seconds = static_cast<std::uint64_t>(uptime / 1000);
        view.active_connections = counts.accepted - counts.closed;
        view.accepted_connections = counts.accepted;
        view.closed_connections = counts.closed;
        view.rejected_connections = counts.rejected;
        view.security_rejected = counts.security_rejected;
        view.security_closed = counts.security_closed;
        view.adc_frames = counts.frames;
        view.adcs_handshakes = counts.handshakes;
        view.received_bytes = counts.received;
        view.sent_bytes = counts.sent;
        view.peak_connections = counts.peak;
        view.listeners_started = !listeners.empty();
        view.accept_cooldown = accept_rate_paused || now < accept_cooldown;
        view.accept_pauses = counts.accept_pauses;
        view.connection_capacity_available = peers.size() < connection_limit;
        view.listeners_ready = view.listeners_started && !view.accept_cooldown;
        view.online_users = users.online();
        view.peak_online_users = users.peak_online;
        view.successful_logins = users.successful_logins;
        view.sessions_accepted = users.sessions.accepted;
        view.sessions_negotiating = users.sessions.negotiating;
        view.sessions_identified = users.sessions.identified;
        view.sessions_ready = users.sessions.ready;
        view.sessions_closing = users.sessions.closing;
        view.sessions_closed = users.sessions.closed;
        view.sessions_created = users.created_sessions;
        view.sessions_completed = users.completed_sessions;
        view.login_samples = users.login_samples;
        view.login_last_ms = users.login_last_ms;
        view.login_max_ms = users.login_max_ms;
        view.reactor_samples = counts.reactor_samples;
        view.reactor_last_ms = counts.reactor_last_ms;
        view.reactor_max_ms = counts.reactor_max_ms;
        view.chat = hub.chat_statistics();
        view.chat_settings = hub.chat_settings();
        view.search = hub.search_statistics();
        view.search_settings = settings.login.search;
        view.transfers = hub.transfer_statistics();
        view.transfer_settings = settings.login.transfers;
        view.kick = hub.kick_statistics();
        view.mute = hub.mute_statistics();
        view.transport_security = counts.transport;
        view.transport_security.tracked_ips = limiter.tracked_peers();
        view.transport_security.tracked_ipv6_64 = limiter.tracked_ipv6_64();
        view.transport_security.tracked_ipv6_48 = limiter.tracked_ipv6_48();
        view.database_enabled = settings.database.enabled;
        view.ban_refresh = ban_refresh;
        view.database_observation = database_observation;
        view.account_refresh = account_refresh;
        view.configuration = settings.configuration;
        view.hub_name = profile.name;
        view.hub_name_editable = !settings.live_token.empty() && settings.editable_profile && settings.editable_profile->editable();
        view.hub_description = profile.description;
        view.hub_topic = profile.topic;
        view.hub_profile_editable = !settings.live_token.empty() && settings.editable_profile && settings.editable_profile->profile_editable();
        view.bot_nickname = profile.bot_nickname;
        view.bot_description = profile.bot_description;
        view.share_limits = profile.share_limits;
        view.user_capacity = profile.user_capacity;
        view.user_limit_revision = profile.user_limit_revision;
        view.user_capacity_status = hub.capacity_status(now, limiter, !settings.adcs_listeners.empty());
        view.user_capacity_status->admission = admission_capacity;
        if (now >= accept_cooldown) {
            view.user_capacity_status->admission.paused = accept_rate_paused
                ? std::optional{users::AdmissionPause::rate} : std::nullopt;
        }
        view.hub_send_user_info = profile.send_user_info();
        sample_process(view, now);

        auto snapshot = std::make_shared<const api::Snapshot>(std::move(view));
        const auto revision = hub.sessions().presence_revision();
        std::optional<users::PresenceDirectory> directory;
        if (revision != published_presence) { hub.sessions().export_presence(directory.emplace()); }
        std::lock_guard lock(status.mutex);
        if (directory) {
            status.users = std::move(*directory);
            published_presence = revision;
        }
        status.snapshot = std::move(snapshot);
        status.hublist_statistics = hub.hublist_statistics(now);
        status.sampled_hublist = active_hublist;
        status.ready = status.snapshot->listeners_ready;
        status.ban_degraded = status.snapshot->ban_refresh.degraded;
    }
};
} // namespace

std::optional<RestartRequest> run(const Settings& settings, logging::Logger& logger, std::stop_token stop,
    const std::function<void()>& ready, const ReadSettings& read_settings) {
    return Reactor(settings, logger, stop).serve(stop, ready, read_settings);
}
} // namespace dc24h::windows
