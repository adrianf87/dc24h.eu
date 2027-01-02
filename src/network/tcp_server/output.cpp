#include "reactor.hpp"

namespace dc24h::network {
using namespace tcp_detail;

bool TcpServer::Reactor::flush_output(Iterator found, std::uint64_t token, const epoll_event& event, bool trace,
                                    std::optional<Cause>& failure, int budget) {
    auto& connection = found->second;
    if (!connection.tls_ready || connection.input_wants_write) { return false; }
    const auto& session = login.session_model(token);
    for (int batch = 0; batch < budget && processing(); ++batch) {
        if (connection.tls &&
            !ClientInterest::ready(event.events, connection.write_wait != adcs::IoStatus::want_read)) { break; }
        if (login.output(token).empty()) { break; }
        if (expire(found, Clock::now())) { return true; }
        const auto output = login.output_for_write(token);
        if (output.empty()) { break; }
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
                    failure = Cause::write_error;
                }
                break;
            }
            sent = result.bytes;
        } else {
            const auto result = ::send(connection.fd.get(), output.data(), output.size(), MSG_NOSIGNAL);
            if (result <= 0) {
                const int error = result < 0 ? errno : 0;
                login.release_unwritten_output(token);
                if (error == EAGAIN || error == EWOULDBLOCK) { break; }
                if (error == EINTR) { continue; }
                connection.socket_error = error;
                failure = Cause::write_error;
                break;
            }
            sent = static_cast<std::size_t>(result);
        }
        if (sent == 0) { failure = Cause::write_error; break; }
        const auto completed_at = Clock::now();
        totals.sent_bytes += static_cast<std::uint64_t>(sent);
        connection.sent += sent;
        if (sent == output.size()) { ++connection.sent_frames; }
        connection.output_progress = completed_at;
        // A write can finish after the login deadline. Enter closing before
        // consuming that completion so the final INF cannot publish readiness.
        if (!session.was_ready() && !session.closing() &&
            completed_at >= client_deadlines(session, connection).login &&
            expire(found, completed_at)) { return true; }
        const bool became_ready = login.consume(token, sent, completed_at);
        // A client receiving traffic may suppress its keepalives.
        if (session.ready()) { connection.last_activity = completed_at; }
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
    return false;
}

} // namespace dc24h::network
