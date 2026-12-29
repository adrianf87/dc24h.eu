#include "hub.hpp"
#include "deadlines.hpp"
#include "../../api/server/status.hpp"
#include "../../network/endpoint.hpp"
#include "../../network/maxmind_location.hpp"
#include "../../operations/stage4/maxminddb.hpp"
#ifdef DC24H_WINDOWS_DATABASE
#include "policy.hpp"
#include "dc24h/admin/moderation_worker.hpp"
#endif
#include "dc24h/platform/inet.hpp"
#include "dc24h/platform/windows.hpp"
#include "dc24h/adcs/tls.hpp"
#include "dc24h/hublist/registration.hpp"

#include <psapi.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <map>
#include <utility>

namespace dc24h::windows {
namespace {
using namespace std::chrono_literals;
using Clock = security::Clock;
using Id = adc::LoginHub::Id;
using Io = adcs::IoStatus;
using Event = logging::ConnectionEvent;

struct Socket {
    SOCKET value{INVALID_SOCKET};
    explicit Socket(SOCKET s) : value(s) {}
    Socket(Socket&& other) noexcept : value(std::exchange(other.value, INVALID_SOCKET)) {}
    ~Socket() { close(); }
    void close() noexcept {
        if (value != INVALID_SOCKET) { closesocket(std::exchange(value, INVALID_SOCKET)); }
    }
};

Socket listen_on(const network::Endpoint& endpoint) {
    network::tcp_detail::SocketLength length{};
    const auto address = network::tcp_detail::socket_address(endpoint, length);
    const auto family = address.ss_family;
    Socket socket(WSASocketW(family, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
    const BOOL exclusive = TRUE;
    u_long nonblocking = 1;
    if (socket.value == INVALID_SOCKET ||
        (family == AF_INET6 && setsockopt(socket.value, IPPROTO_IPV6, IPV6_V6ONLY,
                                         reinterpret_cast<const char*>(&exclusive), sizeof exclusive)) ||
        setsockopt(socket.value, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   reinterpret_cast<const char*>(&exclusive), sizeof exclusive) ||
        ioctlsocket(socket.value, FIONBIO, &nonblocking) ||
        bind(socket.value, reinterpret_cast<const sockaddr*>(&address), length) ||
        listen(socket.value, network::listen_backlog)) {
        throw std::runtime_error("Cannot start Windows listener");
    }
    return socket;
}

struct Peer {
    Socket socket;
    std::string ip;
    std::optional<adcs::Connection> tls;
    bool handshake{}, negotiating{true}, notify_sent{};
    OVERLAPPED rx{}, tx{};
    bool reading{}, writing{};
    std::array<char, 8192> input{};
    std::size_t received{}, sent{}, commit{};
    std::string wire;
    Clock::time_point accepted, last, received_at{}, output_deadline{Clock::time_point::max()};
    std::optional<Clock::time_point> eof;
    adc::StreamDecoder decoder;
    security::TokenBucket bytes;
    security::NegotiationBudget login;
    security::FrameLimiter frames;
    security::FrameDeadline partial;
    unsigned invalid{};

    Peer(Socket socket, std::string ip, Clock::time_point now, const security::Limits& limits,
         const adcs::Context* context)
        : socket(std::move(socket)), ip(std::move(ip)), handshake(context != nullptr),
          accepted(now), last(now), bytes(limits.input_per_connection),
          login(limits.max_login_bytes, limits.max_login_frames),
          frames(limits.max_frames_per_second, limits.frame_burst) {
        if (context) { tls.emplace(*context); }
    }
    bool alive() const { return socket.value != INVALID_SOCKET; }
    bool receive() {
        rx = {};
        DWORD flags{};
        WSABUF buffer{static_cast<ULONG>(input.size()), input.data()};
        reading = WSARecv(socket.value, &buffer, 1, nullptr, &flags, &rx, nullptr) == 0 ||
                  WSAGetLastError() == WSA_IO_PENDING;
        return reading;
    }
    bool send() {
        tx = {};
        WSABUF buffer{static_cast<ULONG>(wire.size() - sent), wire.data() + sent};
        writing = WSASend(socket.value, &buffer, 1, nullptr, 0, &tx, nullptr) == 0 ||
                  WSAGetLastError() == WSA_IO_PENDING;
        return writing;
    }
};

struct Totals {
    std::uint64_t accepted{}, rejected{}, closed{}, frames{}, handshakes{}, received{}, sent{}, security_closed{};
    std::uint64_t accept_pauses{};
    std::size_t peak{};
};

struct Listener {
    Socket socket;
    bool secure;
};

std::uint64_t time_ms(FILETIME time) noexcept {
    return ((std::uint64_t{time.dwHighDateTime} << 32) | time.dwLowDateTime) / 10'000;
}

adc::LoginLimits with_location(adc::LoginLimits login, network::MaxMindLocation& maxmind) {
    login.locate_user = [&maxmind](const std::string& address) { return maxmind.lookup(address); };
    return login;
}

class Reactor {
    const Settings& settings;
    const security::Limits& limits;
    logging::Logger& logger;
    Handle port{CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1)};
    std::atomic<std::shared_ptr<const adcs::Context>> context;
    std::vector<Listener> listeners;
    std::size_t next_listener{};
    Clock::time_point accept_cooldown{};
    network::MaxMindLocation maxmind;
    adc::LoginHub hub;
    security::PeerLimiter limiter;
    security::TokenBucket attempts, starts, work;
    std::map<Id, Peer> peers;
    Id sequence{};
    Totals counts;
    bans::RefreshStatistics ban_refresh;
    bool draining{};
    std::uint64_t published_presence{};
    std::optional<std::pair<Clock::time_point, std::uint64_t>> previous_cpu;
    Clock::time_point started{Clock::now()};
public:
    Reactor(const Settings& s, logging::Logger& sink)
        : settings(s), limits(s.limits), logger(sink), maxmind(s.maxmind_directory), hub(with_location(s.login, maxmind), &sink),
          limiter(limits, std::min(s.login.connections, hub.sessions().capacity())),
          attempts(limits.accept_attempts), starts(limits.tls_starts), work(limits.parser_work) {
        if (!port) { throw std::runtime_error("Cannot create IOCP"); }
        if (s.adc_listeners.empty() && s.adcs_listeners.empty()) {
            throw std::invalid_argument("Configure at least one ADC or ADCS listener");
        }
        if (!s.adcs_listeners.empty()) {
            context.store(std::make_shared<const adcs::Context>(s.certificate, s.private_key));
        }
        for (const auto& endpoint : s.adc_listeners) { listeners.push_back({listen_on(endpoint), false}); }
        for (const auto& endpoint : s.adcs_listeners) { listeners.push_back({listen_on(endpoint), true}); }
    }

    ~Reactor() {
        // A cancelled operation can still deliver a completion. Keep all buffers
        // and OVERLAPPED records alive until Windows has returned ownership.
        for (auto& [id, peer] : peers) { peer.socket.close(); }
        while (std::any_of(peers.begin(), peers.end(), [](const auto& entry) {
            return entry.second.reading || entry.second.writing;
        })) { complete(INFINITE); }
    }

    void serve(std::stop_token stop, void (*ready)()) {
#ifdef DC24H_WINDOWS_DATABASE
        PolicyUpdates changes(settings);
        std::jthread moderation;
        if (settings.login.moderation) {
            moderation = admin::start_moderation(settings.database, settings.login.moderation, settings.login.roles,
                [&](std::string_view message) noexcept { logger.warning(message); });
        }
        ban_refresh = changes.apply(hub);
#endif
        stage4::maxmind::Databases geoip(settings.maxmind_directory);
        Status status;
        if (!settings.gateway_token.empty()) {
            status.maxmind_status = [&] { return geoip.metadata_status().dump(); };
        }
        if (context.load()) {
            status.reload_tls = [&] {
                auto next = std::make_shared<const adcs::Context>(settings.certificate, settings.private_key,
                    std::string_view{}, stop);
                if (stop.stop_requested()) { return false; }
                context.store(std::move(next));
                return true;
            };
        }
        publish(status);
        auto api = start_api(settings.api_token, status);
        auto gateway = start_gateway_monitoring(settings.gateway_token, status);
        std::unique_ptr<hublist::Registrar> registrar;
        if (settings.login.hublist && settings.login.hublist->registers()) {
            auto profile = std::make_shared<const hub::Profile>(settings.login.hub_profile);
            registrar = std::make_unique<hublist::Registrar>([&] { return settings.login.hublist; },
                [profile = std::move(profile)] { return profile; },
                [&](const auto&) {
                    std::lock_guard lock(status.mutex);
                    return std::optional{status.hublist_statistics};
                }, [&] { return !stop.stop_requested(); });
        }
        ready();
        logger.info("Core running");
        logger.event_json(logging::JsonCategory::hub, "hub_ready");
        auto next_status = started;
        while (!stop.stop_requested()) {
#ifdef DC24H_WINDOWS_DATABASE
            ban_refresh = changes.apply(hub);
            hub.poll_moderation();
#endif
            const auto tls = context.load();
            for (std::size_t count = 0; count < listeners.size(); ++count) {
                const auto& listener = listeners[(next_listener + count) % listeners.size()];
                accept_clients(listener.socket.value, listener.secure ? tls.get() : nullptr);
            }
            next_listener = (next_listener + 1) % listeners.size();
            const auto now = Clock::now();
            hub.expire_searches(now);
            advance_peers();
            if (now >= next_status) {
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
        draining = true;
        for (auto& listener : listeners) { listener.socket.close(); }
        const auto stopped = Clock::now();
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
    }

private:
    void advance_peers() {
        for (auto it = peers.begin(); it != peers.end();) {
            auto& [id, peer] = *it;
            if (peer.alive() && (!timely(id, peer, Clock::now()) || !advance(id, peer))) {
                disconnect(id, peer);
            }
            if (!peer.alive() && !peer.reading && !peer.writing) { it = peers.erase(it); }
            else { ++it; }
        }
    }

    void accept_clients(SOCKET listener, const adcs::Context* tls) {
        if (listener == INVALID_SOCKET || Clock::now() < accept_cooldown) { return; }
        for (int i = 0; i < 16 && attempts.available(Clock::now()); ++i) {
            sockaddr_storage address{};
            int length = sizeof address;
            Socket client(accept(listener, reinterpret_cast<sockaddr*>(&address), &length));
            if (client.value == INVALID_SOCKET) {
                const auto error = WSAGetLastError();
                if (error == WSAEWOULDBLOCK) { return; }
                if (error == WSAEMFILE || error == WSAENOBUFS) {
                    accept_cooldown = Clock::now() + 1s;
                    ++counts.accept_pauses;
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
            char ip[INET6_ADDRSTRLEN]{};
            const auto* ipv4 = reinterpret_cast<const sockaddr_in*>(&address);
            const auto* ipv6 = reinterpret_cast<const sockaddr_in6*>(&address);
            const auto family = address.ss_family;
            const void* bytes = family == AF_INET ? static_cast<const void*>(&ipv4->sin_addr) : &ipv6->sin6_addr;
            const std::string_view prefix(static_cast<const char*>(bytes), family == AF_INET6 ? 8 : 0);
            const auto id = ++sequence;
            if (peers.size() >= hub.sessions().capacity() || !inet_ntop(family, bytes, ip, sizeof ip) ||
                hub.ip_banned(ip) || (tls && !starts.admit(now)) ||
                !CreateIoCompletionPort(reinterpret_cast<HANDLE>(client.value), port.get(), id, 0) ||
                limiter.admit(ip, now, tls != nullptr, prefix) != security::PeerLimiter::Admission::accepted) {
                ++counts.rejected;
                continue;
            }
            const auto admitted = peers.try_emplace(id, std::move(client), ip, now, limits, tls).first;
            hub.connect(id, ip, tls ? users::Transport::adcs : users::Transport::adc, now);
            log_connection(Event::accepted, id, admitted->second);
            ++counts.accepted;
            counts.peak = std::max(counts.peak, std::size_t(counts.accepted - counts.closed));
        }
    }

    void disconnect(Id id, Peer& peer) {
        log_connection(draining ? Event::shutdown : Event::peer_closed, id, peer);
        peer.socket.close();
        if (peer.handshake) { limiter.release_tls_handshake(peer.ip); }
        limiter.release(peer.ip, peer.negotiating);
        hub.disconnect(id, !draining);
        ++counts.closed;
    }

    void log_connection(Event event, Id id, const Peer& peer) noexcept {
        const auto secure = peer.tls.has_value();
        logger.connection(event, id, secure);
        if (logger.connection_json_enabled()) {
            logging::ConnectionDetails details;
            details.id = id;
            details.secure = secure;
            details.peer_ip = peer.ip;
            details.tls_ready = secure && !peer.handshake;
            details.login_ready = !peer.negotiating;
            details.invalid_frames = peer.invalid;
            details.duration_ms = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - peer.accepted).count());
            logger.connection_json(logging::connection_event_name(event), details);
        }
    }

    bool complete(DWORD timeout) {
        DWORD size{};
        ULONG_PTR id{};
        OVERLAPPED* operation{};
        const bool ok = GetQueuedCompletionStatus(port.get(), &size, &id, &operation, timeout);
        if (!operation) { return false; }
        auto& peer = peers.at(id);
        const bool read = operation == &peer.rx;
        (read ? peer.reading : peer.writing) = false;
        if (!peer.alive()) { return true; }
        // A completion can arrive after the deadline, or after a policy update
        // forced this session closed. Never publish a late login or retry its
        // remaining output merely because the kernel completed a write.
        const auto now = Clock::now();
        if (!timely(id, peer, now)) { disconnect(id, peer); return true; }
        if (!ok || (!read && !size)) { disconnect(id, peer); }
        else if (read) {
            peer.received = size;
            peer.received_at = now;
            if (!size) { peer.eof = now; }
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
                    counts.sent += peer.commit;
                    if (!hub.must_close(id) && hub.consume(id, peer.commit, now)) {
                        peer.negotiating = false;
                        limiter.complete_login(peer.ip);
                        log_connection(Event::login_ready, id, peer);
                    }
                    if (hub.ready(id)) { peer.last = now; }
                    peer.commit = 0;
                }
            }
        }
        return true;
    }

    bool timely(Id id, Peer& peer, Clock::time_point now) {
        const auto& session = hub.session_model(id);
        return TransportDeadlines{peer.accepted, peer.last, peer.output_deadline, peer.partial.next(),
            session.timeline().closing, peer.eof, session.immediate(), peer.handshake, peer.negotiating}
            .permits(now, limits, settings.idle_timeout);
    }

    bool decode(Id id, Peer& peer, std::string_view input, Clock::time_point read_at) {
        counts.received += input.size();
        if (!peer.bytes.admit(read_at, input.size()) || !limiter.admit_bytes(peer.ip, input.size(), read_at) ||
            (peer.negotiating && !peer.login.admit_bytes(input.size()))) { return false; }
        while (!input.empty() && !hub.closing(id)) {
            peer.partial.observe(read_at, limits.partial_frame_timeout);
            const auto now = Clock::now();
            if (!timely(id, peer, now)) { return false; }
            const auto lf = input.find('\n');
            const auto body = input.substr(0, lf);
            const auto size = body.size() + peer.decoder.buffered_bytes();
            const bool end = lf != input.npos;
            if (size > adc::max_frame_bytes) { return false; }
            if (end && (!peer.frames.admit(now) || (peer.negotiating && !peer.login.admit_frame()) ||
                        !work.admit(now, security::parser_work_units(static_cast<std::uint32_t>(size))))) { return false; }
            const auto result = peer.decoder.feed_part(body, end);
            const auto decoded_at = Clock::now();
            if (!timely(id, peer, decoded_at)) { return false; }
            peer.partial.decoded(now, decoded_at, peer.decoder.in_progress(), false, limits.discard_timeout);
            input.remove_prefix(body.size() + (end ? 1 : 0));
            if (!result) { break; }
            if (const auto* message = std::get_if<adc::Message>(&*result)) {
                if (hub.needs_identity_check(id, *message) && !limiter.identity_check(peer.ip, decoded_at)) { return false; }
                ++counts.frames;
                const auto before_chat = hub.chat_statistics();
                hub.receive(id, *message, decoded_at, size + 1);
                if (settings.logging.chat) {
                    const auto after_chat = hub.chat_statistics();
                    for (std::size_t i = 0; i < chat::event_names.size(); ++i) {
                        if (before_chat.values[i + 1] != after_chat.values[i + 1]) {
                            logger.chat_event(static_cast<chat::Event>(i));
                        }
                    }
                }
            } else if (std::holds_alternative<adc::ParseError>(*result) && ++peer.invalid >= limits.max_invalid_frames) {
                return false;
            }
        }
        return true;
    }

    bool input(Id id, Peer& peer) {
        peer.last = std::max(peer.last, peer.received_at);
        std::string_view bytes(peer.input.data(), std::exchange(peer.received, 0));
        if (!peer.tls) { return decode(id, peer, bytes, peer.received_at); }
        if (!peer.tls->feed(bytes)) { return false; }
        if (peer.handshake) {
            const auto result = peer.tls->handshake();
            if (result.status == Io::want_read) { return true; }
            const auto completed_at = Clock::now();
            if (result.status != Io::complete || !timely(id, peer, completed_at)) { return false; }
            peer.handshake = false;
            ++counts.handshakes;
            limiter.release_tls_handshake(peer.ip);
            hub.transport_ready(id, completed_at, peer.tls->negotiated_version());
            log_connection(Event::tls_ready, id, peer);
        }
        while (!hub.closing(id)) {
            std::array<char, 8192> clear{};
            const auto result = peer.tls->receive(clear.data(), clear.size());
            if (result.status == Io::want_read) { break; }
            if (result.status == Io::closed) {
                hub.close(id, adc::CloseReason::tls_closed);
                break;
            }
            if (result.status != Io::complete ||
                !decode(id, peer, {clear.data(), result.bytes}, peer.received_at)) { return false; }
        }
        return true;
    }

    bool advance(Id id, Peer& peer) {
        if (peer.writing) { return true; }
        if (!peer.wire.empty()) { return peer.send(); } // partial completion
        if (peer.notify_sent) { return false; }
        if (peer.received && !hub.closing(id)) {
            if (!input(id, peer)) {
                ++counts.security_closed;
                return false;
            }
            if (!timely(id, peer, Clock::now())) { return false; }
            if (peer.tls) { peer.wire = peer.tls->drain(); }
        }
        if (peer.wire.empty() && !peer.handshake) {
            const auto frame = hub.output_for_write(id);
            if (hub.session_model(id).immediate()) { return false; }
            if (!frame.empty()) {
                peer.commit = frame.size();
                if (peer.tls) {
                    const auto result = peer.tls->send(frame.data(), frame.size());
                    if (result.status != Io::complete || result.bytes != frame.size()) { return false; }
                    peer.wire = peer.tls->drain();
                    if (peer.wire.empty()) { return false; }
                } else { peer.wire.assign(frame); }
            }
        }
        if (peer.wire.empty() && (peer.eof || hub.must_close(id))) {
            if (!peer.tls || peer.handshake) { return false; }
            (void)peer.tls->send_close_notify();
            peer.notify_sent = true;
            peer.wire = peer.tls->drain();
            if (peer.wire.empty()) { return false; }
        }
        if (!peer.wire.empty()) {
            const auto write_at = Clock::now();
            if (!timely(id, peer, write_at)) { return false; }
            peer.output_deadline = write_at + limits.output_timeout;
            if (!peer.send()) { return false; }
        }
        return peer.eof || hub.closing(id) || peer.reading || peer.receive();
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

    void publish(Status& status) {
        const auto now = Clock::now();
        const auto users = hub.sessions().statistics();
        const auto& profile = settings.login.hub_profile;
        api::Snapshot view;
        view.core_running = true;
        view.uptime_seconds = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(now - started).count());
        view.active_connections = counts.accepted - counts.closed;
        view.accepted_connections = counts.accepted;
        view.closed_connections = counts.closed;
        view.rejected_connections = counts.rejected;
        view.security_rejected = counts.rejected;
        view.security_closed = counts.security_closed;
        view.adc_frames = counts.frames;
        view.adcs_handshakes = counts.handshakes;
        view.received_bytes = counts.received;
        view.sent_bytes = counts.sent;
        view.peak_connections = counts.peak;
        view.listeners_started = !listeners.empty();
        view.accept_cooldown = now < accept_cooldown;
        view.accept_pauses = counts.accept_pauses;
        view.connection_capacity_available = peers.size() < hub.sessions().capacity();
        view.listeners_ready = view.listeners_started && view.connection_capacity_available && !view.accept_cooldown;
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
        view.chat = hub.chat_statistics();
        view.search = hub.search_statistics();
        view.search_settings = settings.login.search;
        view.transfers = hub.transfer_statistics();
        view.transfer_settings = settings.login.transfers;
        view.kick = hub.kick_statistics();
        view.mute = hub.mute_statistics();
        view.transport_security.tracked_ips = limiter.tracked_peers();
        view.transport_security.tracked_ipv6_64 = limiter.tracked_ipv6_64();
        view.transport_security.tracked_ipv6_48 = limiter.tracked_ipv6_48();
        view.database_enabled = settings.database.enabled;
        view.ban_refresh = ban_refresh;
        if (ban_refresh.enabled) { view.database_reachable = !ban_refresh.degraded; }
        view.configuration = settings.configuration;
        view.hub_name = profile.name;
        view.hub_description = profile.description;
        view.hub_topic = profile.topic;
        view.bot_nickname = profile.bot_nickname;
        view.bot_description = profile.bot_description;
        view.share_limits = profile.share_limits;
        view.user_capacity = profile.user_capacity;
        view.hub_send_user_info = profile.send_user_info();
        sample_process(view, now);

        auto json = api::server_detail::status_json(view);
        if (json.ends_with('\n')) { json.pop_back(); }
        const auto revision = hub.sessions().presence_revision();
        std::optional<users::PresenceDirectory> directory;
        if (revision != published_presence) { hub.sessions().export_presence(directory.emplace()); }
        std::lock_guard lock(status.mutex);
        if (directory) {
            status.users = std::move(*directory);
            published_presence = revision;
        }
        status.json = std::move(json);
        status.hublist_statistics = hub.hublist_statistics(now);
        status.ready = view.listeners_ready;
    }
};
} // namespace

void run(const Settings& settings, logging::Logger& logger, std::stop_token stop, void (*ready)()) {
    Reactor(settings, logger).serve(stop, ready);
}
} // namespace dc24h::windows
