#include "reactor.hpp"

namespace dc24h::network {
using namespace tcp_detail;

void TcpServer::Reactor::process_events(const EventBatch& events, int ready_count, ListenerEvents& listener_events) {
    for (int event_index = 0; event_index < ready_count; ++event_index) {
        const auto event = events[static_cast<std::size_t>(event_index)];
        if (!processing()) { break; }
        const auto token = event.data.u64;
        if (token == 0) {
            std::uint64_t wakeups{};
            if (::read(server.wake_fd_, &wakeups, sizeof(wakeups)) < 0 && errno != EAGAIN && errno != EINTR) {
                system_failure("read reactor eventfd");
            }
            continue;
        }
        if (token <= listener_count) {
            listener_events[static_cast<std::size_t>(token - 1)] = event.events;
            continue;
        }
        const auto found = connections.find(token);
        if (found == connections.end()) { continue; } // stale event from a closed connection
        if (login.session_model(token).immediate()) {
            (void)finish_terminal_close(found, event.events);
            continue;
        }
        found->second.readiness.observe(event.events);
        found->second.hung_up |= (event.events & EPOLLHUP) != 0;
        found->second.socket_failed |= (event.events & EPOLLERR) != 0;
        // Check absolute deadlines before allowing newly readable bytes to
        // complete a frame or restart an idle timer.
        if (expire(found, Clock::now())) { continue; }
        const bool trace = server.logger_.connection_json_enabled();

        bool removed = false;
        std::optional<Cause> failure;
        const bool socket_failed = found->second.socket_failed;
        const bool transport_ending = found->second.hung_up || socket_failed;

        if (found->second.tls && !found->second.tls_ready &&
            ClientInterest::ready(event.events, found->second.input_wants_write)) {
            auto& connection = found->second;
            if (!socket_failed && (event.events & (EPOLLRDHUP | EPOLLHUP)) != 0 &&
                connection.tls->transport_received() == 0) {
                // A TCP-only probe can disconnect without ever starting TLS.
                // Let OpenSSL handle any bytes still queued before the FIN.
                char byte;
                if (::recv(connection.fd.get(), &byte, sizeof(byte), MSG_PEEK) == 0) {
                    disconnect(found, Cause::peer_closed);
                    continue;
                }
            }
            ++connection.handshake_calls;
            const auto result = connection.tls->handshake();
            if (result.status == adcs::IoStatus::error) { note_tls_error(connection, result); }
            const auto completed_at = Clock::now();
            if (expire(found, completed_at)) { continue; }
            if (result.status == adcs::IoStatus::complete) {
                // Acknowledge the peer's handshake promptly and keep small
                // ADC replies from waiting on acknowledgments of earlier segments.
                const int enabled = 1;
                (void)::setsockopt(connection.fd.get(), IPPROTO_TCP, TCP_QUICKACK, &enabled, sizeof(enabled));
                (void)::setsockopt(connection.fd.get(), IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled));
                connection.tls_ready = true;
                peer_limiter.release_tls_handshake(connection.peer_key);
                login.transport_ready(token, completed_at, connection.tls->negotiated_version());
                connection.last_activity = completed_at;
                ++totals.adcs_handshakes;
                server.logger_.connection(Event::tls_ready, token, true);
                log_peer("tls_ready", token, connection);
                connection.input_wants_write = false;
            } else if (result.status == adcs::IoStatus::want_write || result.status == adcs::IoStatus::want_read) {
                connection.input_wants_write = result.status == adcs::IoStatus::want_write;
            } else {
                failure = Cause::tls_handshake_failed;
                warn_once(Warning::tls_failure, "ADCS handshake failed; connection closed");
            }
        }

        // Retry a pinned SSL write before any SSL_read. Queue storage and
        // the byte range stay unchanged across WANT_READ/WANT_WRITE.
        // Drain readable data that arrived with a hangup or socket error.
        // On hangup, a pinned write still needs its requested readiness.
        if (!failure && !socket_failed && found->second.tls_ready && !found->second.input_wants_write) {
            if (!transport_ending) {
                if (flush_output(found, token, event, trace, failure)) { continue; }
            } else if (found->second.write_wait == adcs::IoStatus::want_write &&
                       flush_output(found, token, event, trace, failure, 1)) { continue; }
        }
        const bool readable = ClientInterest::ready(event.events, found->second.input_wants_write) ||
            (!found->second.input_wants_write && found->second.tls && found->second.tls->pending());
        // OpenSSL permits a read after a write that wanted read readiness.
        // Drain input without starting another write on a closing transport.
        const bool write_blocks_read = found->second.write_wait &&
            !(transport_ending && found->second.write_wait == adcs::IoStatus::want_read);
        bool read_budget_exhausted = false;

        read_input(found, token, readable, write_blocks_read, failure, removed, read_budget_exhausted);

        if (removed) { continue; }
        if (!transport_ending && !failure && !found->second.write_wait &&
            flush_output(found, token, event, trace, failure)) { continue; }
        const bool drain_input = transport_ending && read_budget_exhausted && !login.closing(token);
        if (socket_failed && !drain_input) {
            auto& connection = found->second;
            if (!connection.socket_error) {
                socklen_t size = sizeof(connection.socket_error);
                if (::getsockopt(connection.fd.get(), SOL_SOCKET, SO_ERROR, &connection.socket_error, &size) != 0) {
                    connection.socket_error = errno;
                }
            }
            if (connection.tls && connection.tls_error_kind == adcs::IoError::none) {
                note_tls_error(connection, {adcs::IoStatus::error, 0, 0, 0, adcs::IoError::transport});
            }
            warn_once(Warning::peer_io, "Network peer I/O failed; connection closed");
        }
        if (failure) {
            disconnect(found, *failure);
            continue;
        }
        if (login.must_close(token)) {
            if (finish_terminal_close(found, event.events)) { continue; }
        } else if ((transport_ending && !drain_input) ||
                   (found->second.tcp_eof && login.output(token).empty())) {
            disconnect(found, socket_failed ? Cause::socket_error : Cause::peer_closed);
            continue;
        }
        // Apply this event's mask before waiting again, even if a large
        // fanout queued interest changes for many other connections.
        ClientQueue::erase(found->second.modified);
        refresh_client(found, Clock::now());
    }
}

} // namespace dc24h::network
