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
