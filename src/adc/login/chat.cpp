#include "output.hpp"
#include "welcome.hpp"
#include "dc24h/adc/chat_validation.hpp"

namespace dc24h::adc {
using namespace login_detail;

chat::EffectiveSettings LoginHub::chat_settings() const noexcept {
    return {limits_.chat, limits_.anti_flood, limits_.welcome_text.has_value(), bool(motd_message_)};
}

void LoginHub::update_chat(chat::Policy policy, std::optional<std::string> welcome, const std::optional<std::string>& motd) {
    auto next_welcome = default_welcome(welcome) ? SharedHubMessageFrame{} : welcome_packet(welcome);
    auto next_motd = welcome_packet(motd);
    auto next_plain_motd = plain_notice_packet(next_motd);
    if (policy != limits_.chat) {
        message_router_.update_policy(policy);
        limits_.chat = policy;
        kick_increment(chat_policy_sequence_);
    }
    limits_.welcome_text = std::move(welcome);
    welcome_message_ = std::move(next_welcome);
    motd_message_ = std::move(next_motd);
    plain_motd_message_ = std::move(next_plain_motd);
}

void LoginHub::route_chat(Id id, const Message& message, users::TimePoint now, chat::Attempt& attempt) {
    auto& sender=*peers_.at(id);
    try {
        const std::string command=std::string(1,static_cast<char>(message.type))+"MSG";
        const auto refuse = [&](std::string_view code, std::string_view reason) {
            (void)enqueue(sender, localized_status(*StatusCode::parse(code), reason, command));
        };
        const bool broadcast = message.type == MessageType::broadcast;
        const auto feature = broadcast ? bans::Feature::public_chat : bans::Feature::private_chat;
        if (feature_restricted(sender, feature)) {
            refuse("125", "Chat is temporarily restricted for this account");
            return;
        }
        const auto actor = broadcast ? authenticated_session(id) : std::nullopt;
        const bool guest_public = broadcast && (!actor || actor->role == accounts::Role::guest);
        const auto& policy = limits_.chat;
        const auto interval = policy.guest_slow_mode_interval;
        const bool within_slow_mode = guest_public && policy.guest_slow_mode != chat::SlowMode::off &&
            sender.last_guest_public_message && now - *sender.last_guest_public_message < interval;
        // Validate an early refusal before capturing the recipient list. Invalid and
        // muted messages still follow the normal adapter's error precedence.
        if (within_slow_mode && policy.guest_slow_mode == chat::SlowMode::enforce &&
            !sender.lifecycle.chat_mute().public_chat &&
            std::holds_alternative<MsgView>(validate_chat(chat_, sender.lifecycle.id(), message, policy))) {
            chat::add_saturating(chat_statistics_.slow_mode_limited);
            if (!sender.last_slow_mode_notice || now - *sender.last_slow_mode_notice >= interval) {
                sender.last_slow_mode_notice = now;
                try {
                    (void)enqueue(sender, localized_status(*StatusCode::parse("100"),
                        "Guest slow mode is active. Wait before sending another public message.", command),
                        Completion::observe, OutputPolicy::best_effort);
                } catch (const std::bad_alloc&) {
                    // Dropping the optional notice leaves the refusal in effect.
                }
            }
            return;
        }
        const auto unavailable=[&] {
            refuse("140", "Private message recipient unavailable");
        };
        auto prepared=message_router_.prepare(sender.lifecycle.id(),message);
        if (const auto* error=std::get_if<RoutingError>(&prepared)) {
            switch (*error) {
            case RoutingError::muted:
                kick_increment(mute_statistics_.values[message.type==MessageType::broadcast?6:7]);
                refuse("125", message.type == MessageType::broadcast ? "Public chat is muted" : "Private chat is muted");
                break;
            case RoutingError::recipient_unavailable: unavailable();break;
            case RoutingError::text_limit: refuse("100", "Chat text limit exceeded"); break;
            case RoutingError::disabled: refuse("125", "Chat operation is disabled"); break;
            case RoutingError::unsupported_type: case RoutingError::private_broadcast: case RoutingError::unsupported_group:
                refuse("125", "Command not implemented"); break;
            case RoutingError::invalid_state: reject(sender,"244",command);break;
            case RoutingError::wrong_source: case RoutingError::invalid_message: reject(sender,"240",command);break;
            }
            return;
        }
        const auto& plan=std::get<RoutedMessage>(prepared);
        const auto result=message_router_.dispatch(plan,[&](users::SessionId recipient,const RoutedFrame& frame) {
            const auto found=peers_.find(recipient.value());
            if (found==peers_.end()) { return false; }
            try { return std::visit([&](const auto& packet) { return enqueue_shared(*found->second,packet); },frame); }
            catch (const std::bad_alloc&) {
                force_close_for_output(*found->second, users::CloseCause::internal_error);
                return false;
            }
        });
        if (const auto* error=std::get_if<chat::Error>(&result)) {
            if (*error==chat::Error::recipient_unavailable) { unavailable(); }
            else if (*error == chat::Error::text_limit) {
                refuse("100", "Chat text limit exceeded");
            } else if (*error == chat::Error::disabled) {
                refuse("125", "Chat operation is disabled");
            } else if(*error==chat::Error::muted){
                kick_increment(mute_statistics_.values[message.type==MessageType::broadcast?6:7]);
                refuse("125", "Chat is muted");
            }else {
                attempt.outcome(chat::Event::internal_error);
                force_close_for_output(sender, users::CloseCause::internal_error);
            }
        } else {
            const auto& report = std::get<chat::DispatchReport>(result);
            attempt.dispatched(broadcast, report.queued, report.unavailable, report.refused);
            if (within_slow_mode) {
                chat::add_saturating(chat_statistics_.slow_mode_observed);
            } else if (guest_public && report.queued != 0) {
                sender.last_guest_public_message = now;
            }
        }
    } catch (const std::bad_alloc&) {
        attempt.outcome(chat::Event::internal_error);
        // Preparation/diagnostic failure cannot publish content. Queue failures
        // are caught per recipient above; never retry a partially routed plan.
        force_close_for_output(sender, users::CloseCause::internal_error);
    }
}
std::variant<chat::DispatchReport, HubMessageError> LoginHub::send_hub_message(
        std::string_view text, std::optional<users::SessionId> target) {
    auto prepared = hub_messages_.prepare(text, target);
    if (const auto* error = std::get_if<HubMessageError>(&prepared)) { return *error; }
    return hub_messages_.dispatch(std::get<HubDelivery>(prepared), [&](users::SessionId recipient, const SharedHubMessageFrame& frame) {
        const auto found = peers_.find(recipient.value());
        if (found == peers_.end()) { return false; }
        try { return enqueue_shared(*found->second, frame); }
        catch (const std::bad_alloc&) {
            force_close_for_output(*found->second, users::CloseCause::internal_error);
            return false;
        }
    });
}
void LoginHub::route_status(Id id, const Message& message, std::string_view command) {
    auto& sender = *peers_.at(id);
    try {
        auto prepared = status_router_.prepare(sender.lifecycle.id(), message);
        if (const auto* error = std::get_if<StatusRoutingError>(&prepared)) {
            if (*error == StatusRoutingError::recipient_unavailable) {
                (void)enqueue(sender, localized_status(*StatusCode::parse("140"), "Status recipient unavailable", command));
            } else {
                reject(sender, *error == StatusRoutingError::invalid_state ? "244" : "240", command);
            }
            return;
        }
        const auto& delivery = std::get<StatusDelivery>(prepared);
        if (message.type == MessageType::direct || message.type == MessageType::echo) {
            transfers::peer_report(transfer_statistics_, delivery.frame()->code().error());
        }
        const auto result = status_router_.dispatch(delivery, [&](users::SessionId recipient, const SharedStatusFrame& frame) {
            const auto found = peers_.find(recipient.value());
            if (found == peers_.end()) { return false; }
            try { return enqueue_shared(*found->second, frame); }
            catch (const std::bad_alloc&) {
                force_close_for_output(*found->second, users::CloseCause::internal_error);
                return false;
            }
        });
        if (std::holds_alternative<StatusRoutingError>(result)) {
            force_close_for_output(sender, users::CloseCause::internal_error);
        }
    } catch (const std::bad_alloc&) {
        force_close_for_output(sender, users::CloseCause::internal_error);
    }
}


} // namespace dc24h::adc
