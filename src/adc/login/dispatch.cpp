#include "output.hpp"
#include "commands.hpp"
#include "diagnostics.hpp"
#include "../wire_syntax.hpp"

namespace dc24h::adc {
using namespace login_detail;
using logging::JsonCategory;

namespace {
std::string_view error_status(const ClientSessionError& error) {
    return std::visit([](auto value) -> std::string_view {
        using T = decltype(value);
        if constexpr (std::is_same_v<T, InfError>) { return inf_status_code(value); }
        else if constexpr (std::is_same_v<T, SupportError>) { return support_status_code(value); }
        else if constexpr (std::is_same_v<T, SidError>) { return sid_status_code(value); }
        else { return value == StateError::invalid_state || value == StateError::invalid_sequence ? "244" : "240"; }
    }, error);
}
} // namespace

std::optional<chat::Event> LoginHub::receive(Id id, const Message& message, chat::FloodClock::time_point chat_now,
                                            std::size_t frame_bytes) {
    const auto found = peers_.find(id);
    const bool eligible = found != peers_.end() && !found->second->lifecycle.closing() && !found->second->lifecycle.immediate();
    const bool to_bot = addressed_to_bot(message);
    const bool chat_message = !to_bot && message.kind == Command::msg &&
        (message.type == MessageType::broadcast || message.type == MessageType::direct || message.type == MessageType::echo);
    const bool search_message = message.kind == Command::sch || message.kind == Command::res;
    const bool connection_request = message.kind == Command::ctm || message.kind == Command::rcm;
    ReceiveAttempts attempts{
        chat::Attempt(eligible && chat_message ? &chat_statistics_ : nullptr),
        search::Attempt(eligible && search_message ? &search_statistics_ : nullptr,
            message.kind == Command::res ? search::Kind::result : search::Kind::query),
        transfers::Attempt(eligible && connection_request ? &transfer_statistics_ : nullptr,
            message.kind == Command::ctm ? transfers::Operation::ctm : transfers::Operation::rcm),
    };
    try { receive_impl(id, message, chat_now, to_bot, attempts); }
    catch (const std::bad_alloc&) {
        // Even a response to an unsupported command can require an allocation.
        if (message.kind == Command::msg) { attempts.chat.outcome(chat::Event::internal_error); }
        if (search_message) { attempts.search.outcome(search::Outcome::error); }
        attempts.transfer.outcome(transfers::Outcome::error);
        attempts.outcome = "error";
        if (found != peers_.end()) {
            auto& peer = *found->second;
            peer.authentication.cancel();
            force_close_for_output(peer, users::CloseCause::internal_error);
        }
    }

    const auto chat_event = attempts.chat.counted_event();
    if (!logger_ || !logger_->connection_json_enabled() || found == peers_.end()) { return chat_event; }
    const auto& session = found->second->lifecycle;
    FrameReport report{attempts.outcome};
    if (!eligible) {
        report.outcome = "closing";
    } else if (chat_message && attempts.hub_command.empty()) {
        const auto& [queued, unavailable, refused] = attempts.chat.deliveries();
        report = {chat::event_names[static_cast<std::size_t>(attempts.chat.event())], queued, unavailable, refused};
    } else if (search_message) {
        const auto& [queued, unavailable, refused, canceled] = attempts.search.deliveries();
        report = {search::outcome_names[static_cast<std::size_t>(attempts.search.outcome())], queued, unavailable, refused, canceled};
    } else if (connection_request) {
        const auto& [queued, refused, canceled, errors] = attempts.transfer.deliveries();
        report = {transfers::outcome_names[static_cast<std::size_t>(attempts.transfer.outcome())], queued, 0, refused, canceled, errors};
    } else if (report.outcome.empty() && (session.closing() || session.immediate())) {
        report.outcome = "closing";
    }
    log_frame(*logger_, "adc_received", id, session.transport(), message, frame_bytes, report, attempts.hub_command);
    return chat_event;
}
void LoginHub::receive_impl(Id id, const Message& message, chat::FloodClock::time_point chat_now,
                            bool to_bot, ReceiveAttempts& attempts) {
    auto& peer = *peers_.at(id);
    if (peer.lifecycle.closing() || peer.lifecycle.immediate()) { return; }
    auto& [attempt, search_attempt, transfer_attempt, outcome, hub_command] = attempts;
    if (peer.lifecycle.phase() == users::Phase::accepted) {
        throw std::logic_error("Application input before transport readiness");
    }
    const auto before = peer.session.state();
    const std::string fourcc(1, static_cast<char>(message.type));
    const std::string offending = fourcc + message.command;
    if (before == ConnectionState::normal && message.kind == Command::inf) {
        if (const auto error = peer.session.check_inbound_inf(message)) {
            reject_inf(peer, error_status(*error), offending, {});
            return;
        }
        const auto decision = peer.presence.admit(chat_now);
        if (!decision.allowed) {
            outcome = "rate_limited";
            if (decision.notify) {
                (void)enqueue(peer, localized_status(*StatusCode::parse("100"), "Presence update rate limit exceeded", offending),
                              Completion::observe, OutputPolicy::best_effort);
            }
            return;
        }
        InfFieldFailure failure;
        auto prepared = inf_updates_.prepare(peer.lifecycle.id(), peer.session, message, &failure);
        if (const auto* error = std::get_if<InfUpdateFailure>(&prepared)) {
            reject_inf(peer, inf_update_status(*error), offending, failure);
            return;
        }
        auto& candidate = std::get<ClientInfo>(prepared);
        if (std::ranges::any_of(message.parameters, [](const auto& token) { return token.starts_with("NI"); })) {
            const auto nickname = *candidate.field("NI");
            if (limits_.authentication &&
                !limits_.authentication->allows_identity(nickname, *candidate.field("ID"), authenticated_account(id))) {
                reject(peer, "223");
                return;
            }
            const auto* found = sessions_.by_nickname(nickname);
            if (found ? found->id().value() != id : bot_nickname_reserved(nickname)) {
                reject(peer, "222");
                return;
            }
        }
        // A small delta can make a full entry too large for a future welcome.
        if (limits_.output_per_client <= max_frame_bytes) {
            const auto snapshot = serialize(candidate.public_message(candidate.source()));
            const auto* wire = std::get_if<std::string>(&snapshot);
            if (!wire || wire->size() > limits_.output_per_client) {
                check_model(sessions_.force_close(peer.lifecycle.id(), users::CloseCause::output_limit, users::Clock::now()));
                return;
            }
        }
        auto staged = InfUpdates::stage(message, *peer.session.info(), candidate, limits_.hub_profile.share_limits);
        if (const auto* error = std::get_if<InfUpdateFailure>(&staged)) {
            if (const auto* violation = std::get_if<users::ShareViolation>(error)) {
                const auto range = limits_.hub_profile.share_limits.effective(candidate.authenticated_role());
                reject(peer, inf_update_status(*error), offending, share_denial(range, *violation));
            } else {
                reject_inf(peer, inf_update_status(*error), offending, failure);
            }
            return;
        }
        auto& [user, delta] = std::get<InfUpdates::StagedUpdate>(staged);
        std::shared_ptr<const PreparedFrame> frame;
        if (delta) {
            // Cancellations take space in the delta but disappear from the snapshot.
            if (delta->wire.size() > limits_.output_per_client) {
                check_model(sessions_.force_close(peer.lifecycle.id(), users::CloseCause::output_limit, users::Clock::now()));
                return;
            }
            frame = std::make_shared<const PreparedFrame>(std::move(*delta));
        }
        if (const auto error = inf_updates_.commit(peer.lifecycle.id(), peer.session, std::move(candidate),
                std::move(user), users::Clock::now())) {
            reject_inf(peer, inf_update_status(*error), offending, failure);
            return;
        }
        observe_message_statistics();
        peer.public_inf.reset();
        if (frame) {
            outcome = "user_updated";
            if (logger_ && logger_->connection_json_enabled()) {
                const auto diagnostic = connection_diagnostic(id);
                logger_->event_json(JsonCategory::adc, "user_updated", {
                    {"connection_id", id}, {"sid", diagnostic.sid}, {"nickname", diagnostic.nickname},
                    {"client", diagnostic.client}, {"client_version", diagnostic.client_version},
                    {"changed_fields", frame->message.parameters.size()},
                });
            }
            relay(peer, frame, true);
        } else { outcome = "unchanged"; }
        return;
    }
    InfFieldFailure failure;
    if (const auto error = peer.session.observe(Direction::from_client, message, &failure)) {
        const auto* state_error = std::get_if<StateError>(&*error);
        if (before == ConnectionState::normal && state_error && *state_error == StateError::unsupported_command) {
            outcome = "unsupported";
            (void)enqueue(peer, localized_status(*StatusCode::parse("125"), "Command not implemented", offending));
            return;
        }
        const auto code = error_status(*error);
        if (std::holds_alternative<InfError>(*error)) {
            reject_inf(peer, code, offending, failure);
            return;
        }
        const auto* support_error = std::get_if<SupportError>(&*error);
        const auto feature = support_error && *support_error == SupportError::session_hash_removed ? "TIGR" : "BASE";
        const auto offending_command = wire::valid_type(message.type) && wire::command_name(message.command)
            ? std::optional<std::string_view>{offending} : std::nullopt;
        reject(peer, code, code == "245" ? std::optional<std::string_view>{feature} : offending_command);
        return;
    }
    if (peer.session.state() == ConnectionState::disconnected) {
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::peer_status,users::Clock::now())); return;
    }
    if (before == ConnectionState::protocol && message.kind == Command::sup) {
        (void)enqueue(peer, *peer.session.support().initial_reply(), Completion::support, OutputPolicy::required);
    } else if (before == ConnectionState::verify && message.kind == Command::pas) {
        if (!peer.pending_account || peer.authentication.verify(message)) { reject(peer,"223"); return; }
        if (peer.session.approve_password(peer.authentication_role)) { reject(peer,"244"); return; }
        if (peer.authentication_role == accounts::Role::pinger) {
            peer.pending_account.reset();
            static const hublist::Settings default_hublist;
            const auto& settings = limits_.hublist ? *limits_.hublist : default_hublist;
            if (enqueue(peer, hublist_information(limits_.hub_profile, settings, hublist_statistics()),
                        Completion::observe, OutputPolicy::required)) {
                check_model(sessions_.begin_close(peer.lifecycle.id(), users::CloseCause::pinger_complete, users::Clock::now()));
            }
            return;
        }
        peer.verified_account = accounts::AccountId::from_value(*peer.pending_account);
        peer.pending_account.reset();
        complete_login(peer);
    } else if (message.kind == Command::inf) {
        const auto& metadata = *peer.session.info();
        // Initial INF validation is unconditional (even when account authentication
        // is disabled). Never enter guest admission or password verification
        // without the successful Tiger(PID)==CID proof.
        if (before == ConnectionState::identify) {
            if (!metadata.identity()) { reject(peer,"227",offending); return; }
            const auto* nickname = sessions_.by_nickname(*metadata.field("NI"));
            if (bot_nickname_reserved(*metadata.field("NI")) || (nickname && nickname->id().value() != id)) {
                reject(peer,"222"); return;
            }
        }
        const std::string cid(*metadata.field("ID"));
        const auto* duplicate = sessions_.by_cid(cid);
        if ((bot_ && cid == bot_->cid) || (duplicate && duplicate->id().value() != id)) { reject(peer, "224"); return; }
        if (before == ConnectionState::identify) {
            if (limits_.bans) {
                const auto now = bans::Directory::now();
                if (const auto ban = limits_.bans->cid(cid, now)) {
                    const auto left = ban->expires_at ? *ban->expires_at - now : -1;
                    reject(peer, ban->expires_at ? "232" : "231", {}, "Access blocked", users::CloseCause::banned, users::Clock::now(), left);
                    return;
                }
            }
            // The manager enforces this again on registration. Preflight before
            // welcome planning/queueing so a full hub discloses no user list.
            const auto nickname = *metadata.field("NI");
            if (sessions_.users_full() &&
                !(authentication_available_ && limits_.authentication && limits_.authentication->is_pinger(nickname))) {
                (void)reject_user_capacity(peer, users::RegistryError::user_capacity_reached);
                return;
            }
            if (limits_.authentication) {
                try {
                    if (!authentication_limiter_.admit_ip(peer.peer_address,chat_now)) { limit_authentication(peer); return; }
                    AuthenticationPreparation decision = GuestAuthentication{};
                    if (authentication_available_) {
                        decision = limits_.authentication->prepare(nickname, cid, peer.lifecycle.transport(), peer.authentication);
                    } else if (!limits_.authentication->allows_identity(nickname, cid, {})) {
                        decision = DeniedAuthentication{};
                    }
                    if (std::holds_alternative<DeniedAuthentication>(decision)) { reject(peer,"223"); return; }
                    if (auto* required = std::get_if<PasswordAuthentication>(&decision)) {
                        if (required->account_id == 0 || required->account_id > 9223372036854775807ULL || !accounts::account_role(required->role)) { reject(peer,"210"); return; }
                        if (limits_.bans) {
                            const auto now = bans::Directory::now();
                            if (const auto ban = limits_.bans->account(required->account_id, now)) {
                                const auto left = ban->expires_at ? *ban->expires_at - now : -1;
                                reject(peer, ban->expires_at ? "232" : "231", {}, "Access blocked", users::CloseCause::banned, users::Clock::now(), left);
                                return;
                            }
                        }
                        if (!authentication_limiter_.admit_account(required->account_id,chat_now)) { limit_authentication(peer); return; }
                        if (required->challenge_deferred) {
                            auto issued = limits_.authentication->open_challenge(required->account_id,peer.authentication);
                            if (!issued) { reject(peer,"210"); return; }
                            required->challenge = std::move(*issued);
                        }
                        if (!peer.authentication.pending() || peer.session.approve_identity(IdentityMode::password_required)) { reject(peer,"210"); return; }
                        peer.pending_account = required->account_id;
                        peer.authentication_role = required->role;
                        (void)enqueue(peer, std::move(required->challenge), Completion::authentication, OutputPolicy::required);
                        return;
                    }
                } catch (const std::bad_alloc&) {
                    peer.authentication.cancel();
                    check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now())); return;
                } catch (const std::exception&) { reject(peer,"210"); return; }
            }
            if (peer.session.approve_identity(IdentityMode::guest)) { reject(peer, "240"); return; }
            complete_login(peer);
        }
    } else if (message.kind == Command::msg) {
        bool invalid_bot_group = false;
        bool plain_bot_message = false;
        if (to_bot) {
            // State validation has already checked the flags and source. The
            // bot also accepts its own SID as an established conversation key.
            const auto flags = std::get<MsgFlags>(parse_msg_flags(std::span(message.parameters).subspan(1)));
            invalid_bot_group = flags.private_group && flags.private_group != Sid::parse(peer.session.sid()) &&
                flags.private_group != bot_->sid;
            plain_bot_message = !flags.third_person.value_or(false);
        }
        const auto* command = invalid_bot_group ? nullptr : find_hub_command(message, to_bot);
        const auto* action = command || invalid_bot_group || (to_bot && !plain_bot_message) ? nullptr :
            find_message_action(message, to_bot);
        if (command || action) {
            // Only a validated command is exempt. The flood guard can still count a refusal below.
            attempt.exclude();
            hub_command = command ? command->name : std::string_view(action->rule.command);
        }
        if (peer.anti_flood && (message.type == MessageType::broadcast || message.type == MessageType::direct || message.type == MessageType::echo)) {
            // Direction/state/source/known-field checks above take precedence.
            // Denied traffic never constructs a fanout plan or private echo.
            const auto decision = peer.anti_flood->admit(message.parameters[0].size(), chat_now);
            if (!decision.allowed) {
                if (!command && !action && message.type == MessageType::broadcast) { kick_increment(peer.public_flood_rejections); }
                outcome = "rate_limited";
                attempt.flood_limited(chat_statistics_);
                if (decision.notify) {
                    try {
                        (void)enqueue(peer, localized_status(*StatusCode::parse("100"), "Chat message rate limit exceeded", offending),
                                      Completion::observe, OutputPolicy::best_effort);
                    }
                    catch (const std::bad_alloc&) {
                        // The optional notice may be dropped if memory is tight.
                    }
                }
                return;
            }
        }
        if (invalid_bot_group) {
            outcome = "bot_message_refused";
            (void)enqueue(peer, localized_status(*StatusCode::parse("125"), "Command not implemented", offending));
            return;
        }
        if (command) { outcome = "hub_command"; route_hub_command(id, message, command->command, chat_now, plain_bot_message); return; }
        if (action) {
            outcome = "hub_command";
            route_message_action(*action, peer, message.parameters.front(), chat_now);
            return;
        }
        if (to_bot) {
            outcome = "bot_message_refused";
            (void)reply_to_command(peer, "The bot accepts only hub commands. Use !help.");
            return;
        }
        route_chat(id, message, chat_now, attempt);
    } else if (message.kind == Command::sch) {
        receive_search(id, message, chat_now, search_attempt);
    } else if (message.kind == Command::res) {
        receive_result(id, message, chat_now, search_attempt);
    } else if (message.kind == Command::ctm || message.kind == Command::rcm) {
        receive_connection(id, message, chat_now, transfer_attempt);
    } else if (message.kind == Command::sta) {
        if (message.type != MessageType::hub) { route_status(id, message, offending); }
    } else if (before == ConnectionState::normal && message.kind != Command::sup) {
        // Transfer handlers remain separate.
        outcome = "unsupported";
        (void)enqueue(peer, localized_status(*StatusCode::parse("125"), "Command not implemented", offending));
    }
}


} // namespace dc24h::adc
