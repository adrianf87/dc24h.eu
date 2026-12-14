#include "reactor.hpp"

namespace dc24h::network {
using namespace tcp_detail;

void TcpServer::Reactor::flush_output(Iterator found, std::uint64_t token, const epoll_event& event, bool trace,
                                    bool& closed, Event& close_reason, int budget) {
    auto& connection = found->second;
    if (!connection.tls_ready || connection.input_wants_write) { return; }
    const auto& session = login.session_model(token);
    for (int batch = 0; batch < budget && processing(); ++batch) {
        if (connection.tls &&
            !ClientInterest::ready(event.events, connection.write_wait != adcs::IoStatus::want_read)) { break; }
        const auto output = login.output(token);
        if (output.empty() || session.immediate()) { break; }
        std::size_t sent = 0;
        if (connection.tls) {
            const auto result = connection.tls->send(output.data(), output.size());
            if (result.status == adcs::IoStatus::want_read || result.status == adcs::IoStatus::want_write) {
                connection.write_wait = result.status;
                break;
            }
            connection.write_wait.reset();
            if (result.status != adcs::IoStatus::complete) {
                if (result.status == adcs::IoStatus::closed) { close_on_tls_notify(found); }
                else {
                    note_tls_error(connection, result);
                    closed = true; close_reason = Event::write_error;
                }
                break;
            }
            sent = result.bytes;
        } else {
            const auto result = ::send(connection.fd.get(), output.data(), output.size(), MSG_NOSIGNAL);
            if (result > 0) { sent = static_cast<std::size_t>(result); }
            else if (result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) { break; }
            else if (result < 0 && errno == EINTR) { continue; }
            else {
                connection.socket_error = result < 0 ? errno : 0;
                closed = true; close_reason = Event::write_error; break;
            }
        }
        if (sent == 0) { closed = true; close_reason = Event::write_error; break; }
        server.sent_bytes_.fetch_add(static_cast<std::uint64_t>(sent));
        connection.sent += sent;
        if (sent == output.size()) { ++connection.sent_frames; }
        const bool became_ready = login.consume(token, sent);
        connection.output_progress = Clock::now();
        // A client receiving traffic may suppress its keepalives.
        if (session.ready()) { connection.last_activity = *connection.output_progress; }
        if (became_ready) {
            peer_limiter.complete_login(connection.peer_key);
            server.logger_.connection(Event::login_ready, token, static_cast<bool>(connection.tls));
            if (trace) {
                // Retain the diagnostic ID after the session revokes its grants on close.
                connection.account_id = login.authenticated_account(token).value_or(0);
                log_peer("login_ready", token, connection);
            }
        }
    }
    if (login.output(token).empty()) { connection.output_progress.reset(); }
}

} // namespace dc24h::network
