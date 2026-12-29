#include "hub.hpp"
#include "deadlines.hpp"
#ifdef DC24H_WINDOWS_DATABASE
#include "policy.hpp"
#endif
#include "dc24h/platform/inet.hpp"
#include "dc24h/platform/windows.hpp"
#include "dc24h/adcs/tls.hpp"
#include "dc24h/version.hpp"

#include <algorithm>
#include <array>
#include <map>
#include <nlohmann/json.hpp>
#include <utility>

namespace dc24h::windows {
namespace {
using namespace std::chrono_literals;
using Clock = security::Clock;
using Id = adc::LoginHub::Id;
using Io = adcs::IoStatus;

struct Socket {
    SOCKET value{INVALID_SOCKET};
    explicit Socket(SOCKET s) : value(s) {}
    Socket(Socket&& other) noexcept : value(std::exchange(other.value, INVALID_SOCKET)) {}
    ~Socket() { close(); }
    void close() noexcept {
        if (value != INVALID_SOCKET) { closesocket(std::exchange(value, INVALID_SOCKET)); }
    }
};

Socket listen_on(const std::string& ip, unsigned short port) {
    if (!port) { return Socket(INVALID_SOCKET); }
    const auto family = ip.find(':') == ip.npos ? AF_INET : AF_INET6;
    Socket socket(WSASocketW(family, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
    sockaddr_in ipv4{};
    ipv4.sin_family = AF_INET;
    ipv4.sin_port = htons(port);
    sockaddr_in6 ipv6{};
    ipv6.sin6_family = AF_INET6;
    ipv6.sin6_port = htons(port);
    const auto* local = family == AF_INET ? reinterpret_cast<const sockaddr*>(&ipv4) :
                                           reinterpret_cast<const sockaddr*>(&ipv6);
    const auto length = static_cast<int>(family == AF_INET ? sizeof ipv4 : sizeof ipv6);
    void* address = family == AF_INET ? static_cast<void*>(&ipv4.sin_addr) : &ipv6.sin6_addr;
    const BOOL exclusive = TRUE;
    u_long nonblocking = 1;
    if (socket.value == INVALID_SOCKET || inet_pton(family, ip.c_str(), address) != 1 ||
        (family == AF_INET6 && setsockopt(socket.value, IPPROTO_IPV6, IPV6_V6ONLY,
                                         reinterpret_cast<const char*>(&exclusive), sizeof exclusive)) ||
        setsockopt(socket.value, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   reinterpret_cast<const char*>(&exclusive), sizeof exclusive) ||
        ioctlsocket(socket.value, FIONBIO, &nonblocking) ||
        bind(socket.value, local, length) || listen(socket.value, SOMAXCONN)) {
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
    std::size_t peak{};
};

class Reactor {
    const Settings& settings;
    const security::Limits& limits;
    Handle port{CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1)};
    std::optional<adcs::Context> context;
    Socket plain, secure;
    adc::LoginHub hub;
    security::PeerLimiter limiter;
    security::TokenBucket attempts, starts, work;
    std::map<Id, Peer> peers;
    Id sequence{};
    Totals counts;
    Clock::time_point started{Clock::now()};
public:
    explicit Reactor(const Settings& s)
        : settings(s), limits(s.limits), plain(listen_on(s.address, s.adc_port)), secure(listen_on(s.address, s.adcs_port)),
          hub(s.login), limiter(limits, s.login.connections),
          attempts(limits.accept_attempts), starts(limits.tls_starts), work(limits.parser_work) {
        if (!port) { throw std::runtime_error("Cannot create IOCP"); }
        if (s.adcs_port) { context.emplace(s.certificate, s.private_key); }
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
#endif
        Status status;
        publish(status);
        auto api = start_api(settings.api_token, status);
        ready();
        auto next_status = started;
        while (!stop.stop_requested()) {
#ifdef DC24H_WINDOWS_DATABASE
            changes.apply(hub);
#endif
            accept_clients(plain.value, nullptr);
            if (context) { accept_clients(secure.value, &*context); }
            const auto now = Clock::now();
            hub.expire_searches(now);
            for (auto it = peers.begin(); it != peers.end();) {
                auto& [id, peer] = *it;
                const auto peer_now = Clock::now();
                if (peer.alive() && (!timely(id, peer, peer_now) || !advance(id, peer))) {
                    disconnect(id, peer);
                }
                if (!peer.alive() && !peer.reading && !peer.writing) { it = peers.erase(it); }
                else { ++it; }
            }
            if (now >= next_status) {
                publish(status);
                next_status = now + 100ms;
            }
            // Bound accept/deadline/SCM latency even when no read completes.
            for (int i = 0; i < 64 && complete(i ? 0 : 20); ++i) {}
        }
    }

private:
    void accept_clients(SOCKET listener, const adcs::Context* tls) {
        if (listener == INVALID_SOCKET) { return; }
        for (int i = 0; i < 16 && attempts.available(Clock::now()); ++i) {
            sockaddr_storage address{};
            int length = sizeof address;
            Socket client(accept(listener, reinterpret_cast<sockaddr*>(&address), &length));
            if (client.value == INVALID_SOCKET) {
                const auto error = WSAGetLastError();
                if (error == WSAEWOULDBLOCK || error == WSAEMFILE || error == WSAENOBUFS) { return; }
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
            if (peers.size() >= settings.login.connections || !inet_ntop(family, bytes, ip, sizeof ip) ||
                hub.ip_banned(ip) || (tls && !starts.admit(now)) ||
                !CreateIoCompletionPort(reinterpret_cast<HANDLE>(client.value), port.get(), id, 0) ||
                limiter.admit(ip, now, tls != nullptr, prefix) != security::PeerLimiter::Admission::accepted) {
                ++counts.rejected;
                continue;
            }
            peers.try_emplace(id, std::move(client), ip, now, limits, tls);
            hub.connect(id, ip, tls ? users::Transport::adcs : users::Transport::adc, now);
            ++counts.accepted;
            counts.peak = std::max(counts.peak, std::size_t(counts.accepted - counts.closed));
        }
    }

    void disconnect(Id id, Peer& peer) {
        peer.socket.close();
        if (peer.handshake) { limiter.release_tls_handshake(peer.ip); }
        limiter.release(peer.ip, peer.negotiating);
        hub.disconnect(id);
        ++counts.closed;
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
            session.timeline().closing, peer.eof, session.immediate(), peer.handshake, peer.negotiating}.permits(now, limits);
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
                hub.receive(id, *message, decoded_at, size + 1);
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

    void publish(Status& status) const {
        using nlohmann::json;
        const auto users = hub.sessions().statistics();
        const auto chat = hub.chat_statistics();
        json messages;
        for (std::size_t i = 0; i < chat.values.size(); ++i) { messages[chat::statistic_names[i]] = chat.values[i]; }
        const json snapshot{
            {"api_version", "v1"},
            {"server", {{"product_id", "dc24h"}, {"name", "dc24h.eu"}, {"version", dc24h::version},
                        {"hub_name", settings.login.hub_profile.name}, {"core_running", true},
                        {"uptime_seconds", std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - started).count()}}},
            {"network", {{"active_connections", counts.accepted - counts.closed}, {"accepted_connections", counts.accepted},
                         {"rejected_connections", counts.rejected}, {"closed_connections", counts.closed},
                         {"adc_frames", counts.frames}, {"adcs_handshakes", counts.handshakes},
                         {"security_rejected", counts.rejected}, {"security_closed", counts.security_closed},
                         {"received_bytes", counts.received}, {"sent_bytes", counts.sent}, {"peak_connections", counts.peak}}},
            {"users", {{"online", users.online()}, {"peak_online", users.peak_online}, {"successful_logins", users.successful_logins}}},
            {"chat", std::move(messages)}, {"database", {{"enabled", settings.database.enabled}}}
        };
        std::lock_guard lock(status.mutex);
        status.json = snapshot.dump();
    }
};
} // namespace

void run(const Settings& settings, std::stop_token stop, void (*ready)()) {
    Reactor(settings).serve(stop, ready);
}
} // namespace dc24h::windows
