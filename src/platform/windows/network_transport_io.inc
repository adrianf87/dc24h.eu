    bool deny_input(Id id, Peer& peer, adc::CloseReason reason, std::string_view event,
                    std::size_t bytes, std::string_view detail) {
        network::log_adc_input(logger, event, id, peer.tls.has_value(), bytes, detail);
        (void)peer.decoder.finish();
        count_security_close(peer);
        begin_close(id, peer, reason, Clock::now());
        return !hub.session_model(id).immediate();
    }

    bool decode(Id id, Peer& peer, std::string_view input, Clock::time_point read_at) {
        if (!check_deadline(id, peer, Clock::now())) { return false; }
        if (hub.closing(id)) { return true; }
        peer.last = std::max(peer.last, read_at);
        const bool connection_credit = peer.bytes.admit(read_at, input.size());
        if (!connection_credit || !limiter.admit_bytes(peer.ip, input.size(), read_at)) {
            ++counts.transport.input_rate_closed;
            return deny_input(id, peer, adc::CloseReason::security_quota, "adc_input_dropped", input.size(),
                connection_credit ? "ip_input_byte_rate" : "connection_input_byte_rate");
        }
        while (!input.empty()) {
            peer.partial.observe(read_at, limits.partial_frame_timeout);
            const auto now = Clock::now();
            if (!check_deadline(id, peer, now)) { return false; }
            if (hub.closing(id)) { break; }
            const auto lf = input.find('\n');
            const auto body = input.substr(0, lf);
            const auto size = body.size() + peer.decoder.buffered_bytes();
            const bool end = lf != input.npos;
            const auto consumed = body.size() + (end ? 1 : 0);
            const auto frame_bytes = size + (end ? 1 : 0);
            if (peer.negotiating && !peer.login.admit_bytes(consumed)) {
                return deny_input(id, peer, adc::CloseReason::negotiation_limit, "adc_frame_dropped", consumed, "negotiation_byte_limit");
            }
            const bool oversized = size > adc::max_frame_bytes;
            if (!peer.decoder.discarding() && (end || oversized)) {
                if (!peer.frames.admit(now)) {
                    return deny_input(id, peer, adc::CloseReason::security_quota, "adc_frame_dropped", frame_bytes, "frame_quota");
                }
                if (peer.negotiating && !peer.login.admit_frame()) {
                    return deny_input(id, peer, adc::CloseReason::negotiation_limit, "adc_frame_dropped", frame_bytes, "negotiation_frame_limit");
                }
                const auto units = security::parser_work_units(oversized ? 0U : static_cast<std::uint32_t>(size));
                if (!work.admit(now, units)) {
                    ++counts.transport.parser_work_closed;
                    return deny_input(id, peer, adc::CloseReason::security_quota, "adc_frame_dropped", frame_bytes, "parser_work_budget");
                }
            }
            std::optional<adc::ParseResult> result;
            try { result = peer.decoder.feed_part(body, end); }
            catch (const std::bad_alloc&) {
                (void)peer.decoder.finish();
                peer.diagnostic_event = Event::adc_parser_allocation;
                return peer.fail(Cause::internal_error);
            }
            const adc::PrivateParameterGuard private_parameters(result ? std::get_if<adc::Message>(&*result) : nullptr);
            const auto decoded_at = Clock::now();
            if (!check_deadline(id, peer, decoded_at)) { return false; }
            if (hub.closing(id)) { break; }
            peer.partial.decoded(now, decoded_at, peer.decoder.in_progress(), peer.decoder.discarding(), limits.discard_timeout);
            input.remove_prefix(consumed);
            if (!result) { continue; }
            if (const auto* message = std::get_if<adc::Message>(&*result)) {
                ++counts.frames;
                ++peer.received_frames;
                if (hub.needs_identity_check(id, *message) && !limiter.identity_check(peer.ip, decoded_at)) {
                    return deny_input(id, peer, adc::CloseReason::identity_limit, "adc_frame_dropped", frame_bytes, "identity_limit");
                }
                const auto chat_event = hub.receive(id, *message, decoded_at, frame_bytes);
                if (hub.closing(id)) { log_peer("closing", id, peer); }
                if (chat_event) { logger.chat_event(*chat_event); }
            } else if (const auto* error = std::get_if<adc::ParseError>(&*result)) {
                log_invalid(id, peer, frame_bytes, *error);
                if (peer.invalid >= limits.max_invalid_frames) {
                    count_security_close(peer);
                    begin_close(id, peer, adc::CloseReason::security_quota, decoded_at);
                    break;
                }
            } else {
                ++peer.keepalives;
                network::log_adc_input(logger, "adc_keepalive", id, peer.tls.has_value(), frame_bytes);
            }
        }
        return true;
    }

    bool input(Id id, Peer& peer, bool terminal = false) {
        const auto size = std::exchange(peer.received, 0);
        const ClearInput clear_read{peer.input.data(), size};
        const std::string_view bytes(peer.input.data(), size);
        if (!peer.tls) { return decode(id, peer, bytes, peer.received_at); }
        if (std::exchange(peer.eof_pending, false)) { peer.tls->end_input(); }
        if (!bytes.empty() && !peer.tls->feed(bytes)) {
            peer.tls_error = {Io::error, 0, 0, 0, adcs::IoError::internal};
            return peer.fail(peer.handshake ? Cause::tls_handshake_failed : Cause::tls_read_error);
        }
        if (peer.handshake) {
            ++peer.handshake_calls;
            const auto result = peer.tls->handshake();
            if (result.status == Io::want_read) { return true; }
            const auto completed_at = Clock::now();
            if (!check_deadline(id, peer, completed_at)) { return false; }
            if (result.status != Io::complete) {
                peer.tls_error = result;
                return peer.fail(Cause::tls_handshake_failed, result.system_error);
            }
            peer.handshake = false;
            ++counts.handshakes;
            limiter.release_tls_handshake(peer.ip);
            hub.transport_ready(id, completed_at, peer.tls->negotiated_version());
            log_connection(Event::tls_ready, id, peer);
        }
        while (terminal || !hub.closing(id)) {
            std::array<char, network::read_buffer_bytes> clear{};
            if (!check_deadline(id, peer, Clock::now())) { return false; }
            const auto result = peer.tls->receive(clear.data(), clear.size());
            if (result.status == Io::want_read) { break; }
            if (result.status == Io::closed) {
                peer.notify_received = true;
                begin_close(id, peer, adc::CloseReason::tls_closed, Clock::now());
                break;
            }
            if (result.status != Io::complete) {
                peer.tls_error = result;
                if (terminal) { return false; }
                return peer.fail(Cause::tls_read_error, result.system_error);
            }
            const ClearInput clear_plaintext{clear.data(), result.bytes};
            peer.received_bytes += result.bytes;
            counts.received += result.bytes;
            if (!terminal && !decode(id, peer, {clear.data(), result.bytes}, peer.received_at)) { return false; }
        }
        return true;
    }

    bool drain_tcp(Peer& peer) {
        if (!peer.tcp_send_closed) {
            // Let Winsock deliver the final ADC reply before releasing the
            // socket. The existing close deadline bounds the wait for peer FIN.
            if (::shutdown(peer.socket.value, SD_SEND) == SOCKET_ERROR) {
                peer.socket_error = WSAGetLastError();
                return false;
            }
            peer.tcp_send_closed = true;
        }
        if (peer.received) {
            OPENSSL_cleanse(peer.input.data(), std::exchange(peer.received, 0));
        }
        return !peer.eof && (peer.reading || peer.receive());
    }

    bool advance(Id id, Peer& peer) try {
        if (peer.writing) { return true; }
        if (!peer.wire.empty()) { return peer.send(); } // Partial completion.
        if (peer.tcp_send_closed) { return drain_tcp(peer); }
        if (peer.notify_sent_at) {
            if (peer.notify_received) { return false; }
            if (std::exchange(peer.read_after_notify, false) || peer.received || peer.eof_pending) {
                if (!input(id, peer, true) || peer.notify_received) { return false; }
            }
            if (peer.eof) { return false; }
            return peer.reading || peer.receive();
        }
        if ((peer.received || peer.eof_pending) && !hub.closing(id)) {
            if (!input(id, peer) || !check_deadline(id, peer, Clock::now())) { return false; }
            if (peer.tls && !peer.drain_tls_output()) { return peer.fail(Cause::write_error); }
        }
        if (peer.wire.empty() && !peer.handshake) {
            const auto frame = hub.output_for_write(id);
            if (hub.session_model(id).immediate()) { return false; }
            if (!frame.empty()) {
                peer.commit = frame.size();
                if (peer.tls) {
                    const auto result = peer.tls->send(frame.data(), frame.size());
                    if (result.status != Io::complete || result.bytes != frame.size()) {
                        peer.tls_error = result;
                        return peer.fail(Cause::write_error, result.system_error);
                    }
                    if (!peer.drain_tls_output() || peer.wire.empty()) { return peer.fail(Cause::write_error); }
                } else { peer.wire.assign(frame); }
            }
        }
        if (peer.wire.empty() && hub.must_close(id)) {
            if (!peer.tls) { return drain_tcp(peer); }
            if (peer.handshake) { return false; }
            const auto result = peer.tls->send_close_notify();
            if (result.status != Io::complete && result.status != Io::closed) {
                peer.tls_error = result;
                return false;
            }
            peer.notify_received = peer.notify_received || result.status == Io::closed;
            if (!peer.drain_tls_output() || peer.wire.empty()) { return false; }
            peer.notify_queued = true;
        }
        if (!peer.wire.empty()) {
            const auto write_at = Clock::now();
            if (!check_deadline(id, peer, write_at)) { return false; }
            peer.output_deadline = write_at + limits.output_timeout;
            if (!peer.send()) { return false; }
        }
        if (peer.eof) { return peer.writing; }
        return hub.closing(id) || peer.reading || peer.receive();
    } catch (const std::bad_alloc&) {
        // Copying ADC output or draining TLS records can allocate.
        return peer.fail(Cause::internal_error);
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

#ifdef DC24H_WINDOWS_DATABASE
    PipeTokenPrincipals live_principals() const {
        const auto current = current_sid();
        if (settings.live_same_user) { return {current, {}}; }
        const auto authority = service_sid();
        if (authority.empty() || authority != current) { private_pipe::fail(); }
        return {authority, private_pipe::lookup_service_sid(L"NT SERVICE\\dc24h-stage4")};
    }

    api::AccountHandler live_handler(const hublist::Registrar* registrar, LiveModerationCall& kick, Status& status,
        std::stop_token stop) {
        auto options = settings.database;
        options.shutdown = stop;
        const api::LiveHubCall live = [&kick, stop](auto action) { return kick.request(std::move(action), stop); };
        auto profile = settings.editable_profile ? api::hub_profile_handler(settings.editable_profile, options, live) : api::AccountHandler{};
        auto hublist = settings.editable_hublist ? api::hublist_handler(settings.editable_hublist, options, [registrar] {
            return registrar ? registrar->status() : nullptr;
        }) : api::AccountHandler{};
        auto moderation = api::stage4_kick_handler(options, status.moderation_instance, live,
            [&status] {
                std::lock_guard lock(status.mutex);
                return status.ban_degraded;
            });
        return [profile = std::move(profile), hublist = std::move(hublist), moderation = std::move(moderation)]
            (const api::Request& request) {
            if (request.method != "POST") { return api::response(405, R"({"error":"method_not_allowed"})"); }
            if (const auto route = classify_stage4_live_route(request.target)) {
                switch (*route) {
                case Stage4LiveRoute::profile: if (profile) { return profile(request); } break;
                case Stage4LiveRoute::hublist: if (hublist) { return hublist(request); } break;
                case Stage4LiveRoute::kick: return moderation(request);
                }
            }
            return api::response(404, R"({"error":"not_found"})");
        };
    }
#endif

    void update_live_settings() {
        if (settings.editable_profile) {
            auto profile = settings.editable_profile->get();
            if (profile != active_profile) {
                hub.update_hub_profile(*profile);
                active_profile = std::move(profile);
            }
        }
        if (settings.editable_hublist) {
            auto updated = settings.editable_hublist->get();
            if (updated != active_hublist) {
                hub.update_hublist(updated);
                active_hublist = std::move(updated);
            }
        }
    }
