#include "reactor.hpp"

namespace dc24h::network {
using namespace tcp_detail;

void TcpServer::Reactor::record_frame(Iterator found, std::uint64_t token, std::size_t frame_input_bytes, const adc::ParseResult& result) {
    auto& connection = found->second;
    if (const auto* message = std::get_if<adc::Message>(&result)) {
        server.adc_frames_.fetch_add(1);
        ++connection.received_frames;
        if (message->kind == adc::Command::unknown) { server.adc_unknown_.fetch_add(1); }
        if (login.needs_identity_check(token,*message) && !peer_limiter.identity_check(connection.peer_key,Clock::now())) {
            connection.security_violation = connection.identity_violation = true;
            log_adc_input(server.logger_, "adc_frame_dropped", token, connection, frame_input_bytes, "identity_limit");
            return; // No INF validation/Tiger work on a denied attempt.
        }
        const auto before_chat = login.chat_statistics();
        const bool was_closing = login.closing(token);
        login.receive(token, *message, chat::FloodClock::now(), frame_input_bytes);
        if (!was_closing && login.closing(token)) { log_peer("closing", token, connection); }
        if (!was_closing && login.session_model(token).terminal_cause() == Cause::authentication_limit) {
            count_security_close(connection);
            warn_once(Warning::authentication_limit,"Authentication attempt limit reached; connection closed");
        }
        const auto after_chat = login.chat_statistics();
        for (std::size_t i = 0; i < chat::event_names.size(); ++i) {
            if (before_chat.values[i+1] != after_chat.values[i+1]) {
                server.logger_.chat_event(static_cast<chat::Event>(i));
            }
        }
    } else if (std::holds_alternative<adc::KeepAlive>(result)) {
        server.adc_keepalives_.fetch_add(1);
        ++connection.keepalives;
        log_adc_input(server.logger_, "adc_keepalive", token, connection, frame_input_bytes);
    } else {
        server.adc_invalid_.fetch_add(1);
        ++connection.invalid_frames;
        log_adc_input(server.logger_, "adc_invalid_frame", token, connection, frame_input_bytes,
                      adc::parse_error_name(std::get<adc::ParseError>(result)));
        warn_once(Warning::invalid_frame, "ADC invalid frame rejected; payload omitted");
        if (connection.invalid_frames >= server.options_.security.max_invalid_frames) {
            connection.security_violation = true;
        }
    }
}

void TcpServer::Reactor::read_input(Iterator found, std::uint64_t token, bool readable, bool write_blocks_read,
                                  std::optional<Cause>& failure, bool& removed, bool& read_budget_exhausted) {
    std::size_t frame_input_bytes{};
    auto quota_warning = std::pair{Warning::frame_quota,
        std::string_view("Security frame quota reached; connection closed")};
    if (!failure && found->second.tls_ready && !write_blocks_read &&
        (!login.closing(token) || found->second.input_wants_write) && !found->second.tcp_eof && readable) {
        for (int batch = 0; batch < read_budget && processing(); ++batch) {
            if (expire(found, Clock::now())) { removed = true; break; }
            if (login.closing(token) && !found->second.input_wants_write) { break; }
            std::size_t size = 0;
            if (found->second.tls) {
                const auto result = found->second.tls->receive(found->second.input.data(), found->second.input.size());
                if (result.status == adcs::IoStatus::complete) {
                    size = result.bytes;
                    found->second.input_wants_write = false;
                } else if (result.status == adcs::IoStatus::want_read ||
                           result.status == adcs::IoStatus::want_write) {
                    found->second.input_wants_write = result.status == adcs::IoStatus::want_write;
                    break;
                } else {
                    if (result.status == adcs::IoStatus::closed) {
                        close_on_tls_notify(found);
                    } else {
                        note_tls_error(found->second, result);
                        failure = Cause::tls_read_error;
                        warn_once(Warning::peer_io, "Network peer I/O failed; connection closed");
                    }
                    break;
                }
            } else {
                const auto received = ::recv(found->second.fd.get(), found->second.input.data(), found->second.input.size(), 0);
                if (received > 0) {
                    size = static_cast<std::size_t>(received);
                } else if (received == 0) {
                    // All input before FIN has been read. The send half
                    // can still deliver replies within the close budget.
                    found->second.readiness.end_input();
                    found->second.tcp_eof = Clock::now();
                    break;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                } else if (errno != EINTR) {
                    found->second.socket_error = errno;
                    failure = Cause::tcp_read_error;
                    warn_once(Warning::peer_io, "Network peer I/O failed; connection closed");
                    break;
                } else {
                    continue;
                }
            }
            if (size == 0) { break; }
            const auto read_at = Clock::now();
            auto& connection = found->second;
            connection.received += size;
            server.received_bytes_.fetch_add(static_cast<std::uint64_t>(size));
            if (expire(found, read_at)) { removed = true; break; }
            if (login.closing(token)) {
                // Finish an existing SSL_read WANT_WRITE dependency,
                // then discard plaintext and resume terminal output.
                connection.clear_input(size);
                break;
            }
            connection.last_activity = read_at;
            const bool connection_credit = connection.byte_budget.admit(read_at, size);
            if (!connection_credit || !peer_limiter.admit_bytes(connection.peer_key, size, read_at)) {
                connection.security_violation = true;
                server.input_rate_closed_.fetch_add(1);
                quota_warning = {Warning::input_rate, "Security input byte rate reached; connection closed"};
                log_adc_input(server.logger_, "adc_input_dropped", token, connection, size,
                              connection_credit ? "ip_input_byte_rate" : "connection_input_byte_rate");
                (void)connection.decoder.finish();
            }
            // At most one decoder result per segment. Stop immediately
            // after a quota breach rather than parsing the remainder.
            auto input = std::string_view(connection.input.data(), size);
            const auto& session = login.session_model(token);
            // Buffered frames may still be counted after a terminal command.
            // Keep the lifetime budget until the session has completed login.
            const bool pending_login = !session.was_ready();
            const auto session_deadline = [&] {
                auto times = client_deadlines(session, connection);
                times.partial = no_deadline;
                return times.next();
            };
            auto other_deadline = session_deadline();
            while (!input.empty() && !connection.security_violation) {
                const auto now = Clock::now();
                connection.frame_deadline.observe(read_at, server.options_.security.partial_frame_timeout);
                const auto deadline = std::min(other_deadline, connection.frame_deadline.next());
                if (now >= deadline) {
                    removed = expire(found, now);
                    break;
                }
                const auto lf = input.find('\n');
                const bool terminated = lf != std::string_view::npos;
                const auto body = input.substr(0, lf);
                const auto length = body.size() + (terminated ? 1U : 0U);
                if (pending_login && !connection.negotiation.admit_bytes(length)) {
                    connection.security_violation = connection.negotiation_violation = true;
                    log_adc_input(server.logger_, "adc_frame_dropped", token, connection, length, "negotiation_byte_limit");
                    (void)connection.decoder.finish();
                    break; // Includes unfinished/discarded bytes, before decoder allocation/work.
                }
                const auto body_bytes = connection.decoder.buffered_bytes() + body.size();
                frame_input_bytes = body_bytes + (terminated ? 1U : 0U);
                const bool oversized = body_bytes > adc::max_frame_bytes;
                const bool produces_result = !connection.decoder.discarding() && (terminated || oversized);
                if (produces_result) {
                    const bool over_rate = !connection.frame_budget.admit(now);
                    const bool over_negotiation = !over_rate && pending_login && !connection.negotiation.admit_frame();
                    if (over_rate || over_negotiation) {
                        connection.security_violation = true;
                        connection.negotiation_violation = over_negotiation;
                        log_adc_input(server.logger_, "adc_frame_dropped", token, connection, frame_input_bytes,
                                      over_rate ? "frame_quota" : "negotiation_frame_limit");
                        (void)connection.decoder.finish(); // This frame has already been accounted for.
                        break;
                    }
                    const auto work = security::parser_work_units(
                        oversized ? 0U : static_cast<std::uint32_t>(body_bytes));
                    if (!parser_budget.admit(now, work)) {
                        connection.security_violation = true;
                        server.parser_work_closed_.fetch_add(1);
                        quota_warning = {Warning::parser_work, "Security parser work budget reached; connection closed"};
                        log_adc_input(server.logger_, "adc_frame_dropped", token, connection, frame_input_bytes, "parser_work_budget");
                        (void)connection.decoder.finish();
                        break;
                    }
                }
                std::optional<adc::ParseResult> result;
                try {
                    result = connection.decoder.feed_part(body, terminated);
                } catch (const std::bad_alloc&) {
                    // Parsing has not dispatched a message into the session model.
                    (void)connection.decoder.finish();
                    warn_once(Warning::parser_memory, "ADC parser allocation failed; connection closed");
                    disconnect(found, Cause::internal_error, Event::adc_parser_allocation);
                    removed = true;
                    break;
                }
                const adc::PrivateParameterGuard private_parameters(result ? std::get_if<adc::Message>(&*result) : nullptr);
                const auto decoded_at = Clock::now();
                connection.frame_deadline.decoded(now, decoded_at, connection.decoder.in_progress(),
                                                  connection.decoder.discarding(), server.options_.security.discard_timeout);
                // Preserve parse accounting for coalesced input after a
                // protocol close. A deadline still gates every result.
                if (decoded_at >= std::min(deadline, connection.frame_deadline.next())) {
                    removed = expire(found, decoded_at);
                    break;
                }
                if (result) {
                    record_frame(found, token, frame_input_bytes, *result);
                    // Dispatch can change login or output state.
                    if (std::holds_alternative<adc::Message>(*result)) { other_deadline = session_deadline(); }
                }
                input.remove_prefix(length);
            }
            if (removed) { break; }
            connection.clear_input(size);
            if (found->second.security_violation) {
                count_security_close(found->second);
                if (found->second.negotiation_violation) {
                    warn_once(Warning::negotiation_limit, "Security negotiation limit reached; connection closed");
                    begin_close(found, adc::CloseReason::negotiation_limit, Clock::now());
                } else if (found->second.identity_violation) {
                    warn_once(Warning::identity_limit, "Security identity verification limit reached; connection closed");
                    begin_close(found, adc::CloseReason::identity_limit, Clock::now());
                } else {
                    warn_once(quota_warning.first, quota_warning.second);
                    begin_close(found, adc::CloseReason::security_quota, Clock::now());
                }
                break;
            }
            if (login.closing(token)) { break; }
            read_budget_exhausted = batch + 1 == read_budget;
        }
    }
}

} // namespace dc24h::network
