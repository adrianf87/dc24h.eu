#include "reactor.hpp"
#include "../connection_diagnostics.hpp"

#include <openssl/crypto.h>

namespace dc24h::network {
using namespace tcp_detail;

tcp_detail::Connection::~Connection() { clear_input(input.size()); }

void tcp_detail::Connection::clear_input(std::size_t bytes) noexcept {
    OPENSSL_cleanse(input.data(), bytes);
}

void TcpServer::Reactor::disconnect(Iterator iterator, Cause cause, std::optional<Event> diagnostic) {
    const auto id = iterator->first;
    const bool was_ready = login.session_model(id).was_ready();
    auto& connection = iterator->second;
    if (connection.tls && !connection.tls_ready) {
        server.adcs_incomplete_.fetch_add(1);
        peer_limiter.release_tls_handshake(connection.peer_key);
    }
    if (connection.tls_close_sent_at && !connection.tls_close_notify_received) {
        ++tls_unacknowledged_shutdowns;
    }
    const auto remaining = connection.decoder.buffered_bytes();
    if (const auto error = connection.decoder.finish()) {
        server.adc_invalid_.fetch_add(1);
        ++connection.invalid_frames;
        log_adc_input(server.logger_, "adc_invalid_frame", id, connection, remaining, adc::parse_error_name(*error));
        warn_once(Warning::invalid_frame, "ADC invalid frame rejected; payload omitted");
    }
    const auto event = diagnostic.value_or(connection_event(cause));
    log_peer(logging::connection_event_name(event), id, connection, cause);
    server.logger_.connection(event, id, static_cast<bool>(connection.tls));
    // DEL before close; event tokens are never reused even when the OS reuses an fd.
    ::epoll_ctl(epoll.get(), EPOLL_CTL_DEL, connection.fd.get(), nullptr);
    ClientQueue::erase(connection.modified);
    ClientQueue::erase(connection.buffered);
    deadlines.erase(connection.deadline);
    peer_limiter.release(connection.peer_key, !was_ready);
    connections.erase(iterator);
    server.active_.fetch_sub(1);
    server.closed_.fetch_add(1);
    // Transport cleanup is already committed when LoginHub announces departure.
    const bool announce = server.listener_state_.load() != ListenerState::inactive && cause != Cause::shutdown;
    login.disconnect(id, announce, cause, Clock::now());
}

void TcpServer::Reactor::count_security_close(Connection& connection) {
    if (!connection.security_counted) { connection.security_counted=true; server.security_closed_.fetch_add(1); }
}

void TcpServer::Reactor::begin_close(Iterator iterator, adc::CloseReason reason, Clock::time_point now) {
    login.close(iterator->first, reason, now);
}

void TcpServer::Reactor::refresh_client(Iterator entry, Clock::time_point now) {
    if (expire(entry, now)) { return; }
    const auto token = entry->first;
    auto& connection = entry->second;
    const bool pending = !login.output(token).empty();
    const bool closing = login.closing(token);
    if (login.must_close(token) && finish_terminal_close(entry, std::nullopt)) { return; }
    if (connection.tcp_eof && !pending && !closing) {
        disconnect(entry, Cause::peer_closed);
        return;
    }
    if (pending && !connection.output_progress) { connection.output_progress = now; }
    if (!pending) { connection.output_progress.reset(); }
    bool read = !connection.input_wants_write && !closing && !connection.tcp_eof;
    bool write = connection.input_wants_write || (connection.tls_ready && pending);
    const auto wait = connection.tls_close_wait ? connection.tls_close_wait : connection.write_wait;
    if (wait) {
        read = *wait == adcs::IoStatus::want_read;
        write = *wait == adcs::IoStatus::want_write;
    }
    const auto interest = connection.readiness.mask(read, write);
    if (interest != connection.interest) {
        update_client_interest(epoll.get(), connection.fd.get(), token, interest);
        connection.interest = interest;
    }
    const bool can_read_buffered = (!closing && !wait) || connection.tls_close_sent_at.has_value();
    if (read && can_read_buffered && connection.tls && connection.tls_ready && connection.tls->pending()) {
        buffered.push(connection.buffered);
    } else {
        ClientQueue::erase(connection.buffered);
    }
    const auto next = client_deadlines(login.session_model(token), connection).next();
    if (next != connection.deadline->first) {
        auto node = deadlines.extract(connection.deadline);
        node.key() = next;
        connection.deadline = deadlines.insert(std::move(node));
    }
}

} // namespace dc24h::network
