#include "reactor.hpp"

namespace dc24h::network {
using namespace tcp_detail;

bool TcpServer::Reactor::finish_terminal_close(Iterator iterator, std::optional<std::uint32_t> readiness) {
    const auto id = iterator->first;
    auto& connection = iterator->second;
    const auto& session = login.session_model(id);
    const auto cause = session.terminal_cause().value_or(Cause::protocol_rejected);
    if (cause == Cause::output_limit) { count_security_close(connection); }
    if (session.immediate() || !connection.tls || !connection.tls_ready || connection.socket_failed ||
        (connection.hung_up && !connection.tls_close_sent_at)) {
        disconnect(iterator, cause);
        return true;
    }
    if (connection.write_wait || connection.input_wants_write) { return false; }
    if (expire(iterator, Clock::now())) { return true; }
    const auto ready_for = [&](adcs::IoStatus wait) {
        return readiness && ClientInterest::ready(*readiness, wait == adcs::IoStatus::want_write);
    };
    if (!connection.tls_close_sent_at) {
        if (connection.tls_close_wait && !ready_for(*connection.tls_close_wait)) { return false; }
        const auto result = connection.tls->send_close_notify();
        if (result.status == adcs::IoStatus::want_read || result.status == adcs::IoStatus::want_write) {
            connection.tls_close_wait = result.status;
            return false;
        }
        if (result.status != adcs::IoStatus::error) { connection.tls_close_sent_at = Clock::now(); }
        if (result.status != adcs::IoStatus::complete) {
            if (result.status == adcs::IoStatus::closed) { connection.tls_close_notify_received = true; }
            else { note_tls_error(connection, result); }
            disconnect(iterator, cause);
            return true;
        }
        connection.tls_close_wait = adcs::IoStatus::want_read;
    }
    // Drain TLS control messages and any input sent before the peer alert.
    // The application session is already terminal, so that input is discarded.
    const auto wait = *connection.tls_close_wait;
    if (!readiness) { return false; }
    if (ready_for(wait) || (wait == adcs::IoStatus::want_read && connection.tls->pending())) {
        for (int batch = 0; batch < read_budget && processing(); ++batch) {
            if (expire(iterator, Clock::now())) { return true; }
            const auto result = connection.tls->receive(connection.input.data(), connection.input.size());
            if (result.status == adcs::IoStatus::complete) {
                connection.clear_input(result.bytes);
                connection.tls_close_wait = adcs::IoStatus::want_read;
                connection.received += result.bytes;
                server.received_bytes_.fetch_add(result.bytes);
                continue;
            }
            if (result.status == adcs::IoStatus::want_read || result.status == adcs::IoStatus::want_write) {
                if (!connection.hung_up) {
                    connection.tls_close_wait = result.status;
                    return false;
                }
            } else if (result.status == adcs::IoStatus::closed) {
                connection.tls_close_notify_received = true;
            } else {
                note_tls_error(connection, result);
            }
            disconnect(iterator, cause);
            return true;
        }
        return false;
    }
    if (connection.hung_up) {
        disconnect(iterator, cause);
        return true;
    }
    return false;
}

void TcpServer::Reactor::close_on_tls_notify(Iterator found) {
    found->second.input_wants_write = false;
    found->second.tls_close_notify_received = true;
    begin_close(found, adc::CloseReason::tls_closed, Clock::now());
}

} // namespace dc24h::network
