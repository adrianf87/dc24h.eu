#include "reactor.hpp"

namespace dc24h::network {
using namespace tcp_detail;

void TcpServer::Reactor::admit_client(Fd& client, const sockaddr_storage& remote, bool secure) {
    bool rejected = false;
    const auto reject = [&](std::string_view reason, int error = 0) noexcept {
        if (rejected || client.get() == -1) { return; }
        rejected = true;
        server.rejected_.fetch_add(1);
        if (!server.logger_.connection_json_enabled()) { return; }
        try {
            const auto key = peer_identity(remote);
            const auto endpoint = bound_address(client.get());
            logging::ConnectionDetails d{};
            d.secure = secure; d.peer_ip = std::string_view(key).substr(2);
            d.socket_error = error;
            d.peer_port = peer_port(remote); d.local_endpoint = endpoint;
            server.logger_.connection_json(reason, d);
        } catch (...) { /* Best effort. */ }
    };
    if (connections.size() >= server.options_.max_connections) {
        login.note_capacity_denial(users::CapacityDenialTracker::Gate::connection, Clock::now());
        reject("connection_limit");
        warn_once(Warning::connection_limit, "Network connection limit reached; excess peer rejected");
        return;
    }
    if (login.sessions().sessions_full()) {
        login.note_capacity_denial(users::CapacityDenialTracker::Gate::session, Clock::now());
        reject("session_limit");
        warn_once(Warning::session_limit, "User session limit reached; excess peer rejected");
        return;
    }
    try {
        const auto admitted_at = Clock::now();
        const auto key = peer_identity(remote);
        const auto address = std::string_view(key).substr(2);
        const auto banned = login.admission_ip_banned(address, secure);
        login.observe_ip_admission(address, banned);
        if (banned) {
            reject("ip_banned");
            server.security_rejected_.fetch_add(1);
            return;
        }
        using Admission = security::PeerLimiter::Admission;
        if (secure && !tls_start_budget.available(admitted_at)) {
            server.tls_rate_rejected_.fetch_add(1);
            server.security_rejected_.fetch_add(1);
            reject("tls_start_rate");
            warn_once(Warning::tls_rate, "ADCS handshake start rate reached; peer rejected");
            return;
        }
        const auto [admitted, shared_limit] = peer_limiter.admit_with_details(key, admitted_at, secure, peer_ipv6_prefix(remote));
        if (admitted != Admission::accepted) {
            using Gate = users::CapacityDenialTracker::Gate;
            server.security_rejected_.fetch_add(1);
            if (shared_limit) {
                login.note_capacity_denial(admitted == Admission::tls_handshake_limit ? Gate::tls_handshake : Gate::pending_login,
                                           admitted_at);
            }
            if (admitted == Admission::tls_handshake_limit) {
                ++tls_handshake_rejections;
                reject("tls_handshake_limit");
                warn_once(Warning::tls_handshake_limit, "ADCS pending handshake limit reached; peer rejected");
            } else if (admitted == Admission::history_full) {
                server.history_rejected_.fetch_add(1);
                reject("admission_history_full");
                warn_once(Warning::history_full, "Security admission history is full; peer rejected");
            } else {
                reject("admission_quota");
                warn_once(Warning::admission_quota, "Security admission or pending-login quota reached; peer rejected");
            }
            return;
        }
        ClientAdmission admission{peer_limiter, key, epoll.get(), client.get(), connections, deadlines, secure, {}};
        const auto allocated = session_ids.acquire();
        if (!allocated) {
            reject("session_id_limit");
            warn_once(Warning::session_id_limit, "Session identifier space exhausted; peer rejected");
            return;
        }
        const auto token = allocated->value();
        if (!protect_tcp_socket(client.get(), tcp_user_timeout)) {
            reject("tcp_protection_failed", errno);
            warn_once(Warning::tcp_protection, "TCP socket protection failed; peer rejected");
            return;
        }
        std::unique_ptr<adcs::Connection> tls;
        if (secure) {
            (void)tls_start_budget.admit(admitted_at);
            try {
                const auto context = std::atomic_load(&server.tls_context_);
                tls = std::make_unique<adcs::Connection>(*context, client.get());
            } catch (const std::bad_alloc&) {
                throw;
            } catch (const std::exception&) {
                reject("tls_initialization_failed");
                warn_once(Warning::tls_failure, "ADCS session initialization failed; peer rejected");
                return;
            }
        }
        if (const auto error = add_watch(epoll.get(), client.get(), token, ClientInterest::input)) {
            if (!watch_resource_error(error)) {
                reject("epoll_watch_failed", error);
                throw std::system_error(error, std::generic_category(), "epoll_ctl ADD");
            }
            reject("epoll_resource_limit", error);
            server.logger_.error("TCP epoll watch resource limit; retrying in one second");
            pause_accepting("epoll_resource_limit", error);
            return;
        }
        admission.watched = true;
        const auto [entry, inserted] = connections.try_emplace(token, token, admitted_at, key, std::move(tls), server.options_.security);
        if (!inserted) { throw std::logic_error("Duplicate transport connection ID"); }
        admission.transport = entry;
        auto& connection = entry->second;
        connection.deadline = deadlines.emplace(no_deadline, token);
        admission.indexed = true;
        login.connect(token, address, secure ? users::Transport::adcs : users::Transport::adc, admitted_at);

        connection.fd = std::move(client);
        admission.committed = true;
        modified.push(connection.modified);
        const auto active = connections.size();
        server.peak_connections_.store(std::max(server.peak_connections_.load(), active));
        server.accepted_.fetch_add(1);
        server.active_.store(active);
        server.logger_.connection(Event::accepted, token, secure);
        if (server.logger_.connection_json_enabled()) {
            connection.peer_port = peer_port(remote);
            try { connection.local_endpoint = bound_address(connection.fd.get()); } catch (...) {}
            log_peer("accepted", token, connection);
        }
    } catch (const std::bad_alloc&) {
        if (rejected || client.get() == -1) { throw; }
        reject("admission_allocation", ENOMEM);
        warn_once(Warning::admission_memory, "TCP admission allocation failed; retrying in one second");
        pause_accepting("admission_allocation", ENOMEM);
    } catch (...) {
        reject("admission_failed");
        throw;
    }
}

} // namespace dc24h::network
