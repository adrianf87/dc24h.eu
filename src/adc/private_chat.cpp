#include "dc24h/adc/private_chat.hpp"
#include "dc24h/adc/shared_frame.hpp"
#include "dc24h/adc/chat_validation.hpp"

namespace dc24h::adc {
std::variant<PrivateDelivery, PrivateChatError> PrivateChat::prepare(users::SessionId sender, const Message& message) const {
    const auto checked=validate_chat(core_,sender,message,policy_);
    const auto* view=std::get_if<MsgView>(&checked);
    if (!view) {
        switch (std::get<ChatValidationError>(checked)) {
        case ChatValidationError::invalid_state: return PrivateChatError::invalid_state;
        case ChatValidationError::wrong_source: return PrivateChatError::wrong_source;
        case ChatValidationError::unsupported_type:
        case ChatValidationError::private_broadcast: return PrivateChatError::unsupported_type;
        case ChatValidationError::unsupported_group: return PrivateChatError::unsupported_group;
        case ChatValidationError::text_limit: return PrivateChatError::text_limit;
        case ChatValidationError::disabled: return PrivateChatError::disabled;
        default: return PrivateChatError::invalid_message;
        }
    }
    if (message.type!=MessageType::direct && message.type!=MessageType::echo) { return PrivateChatError::unsupported_type; }
    const auto& target = *message.target;
    auto prepared=core_.prepare_direct(sender,*message.source,target,view->text,
        view->third_person,message.type==MessageType::echo);
    if (const auto* error=std::get_if<chat::Error>(&prepared)) {
        switch (*error) {
        case chat::Error::missing_sender: case chat::Error::sender_not_ready: return PrivateChatError::invalid_state;
        case chat::Error::muted: return PrivateChatError::muted;
        case chat::Error::wrong_source: return PrivateChatError::wrong_source;
        case chat::Error::recipient_unavailable: return PrivateChatError::recipient_unavailable;
        default: return PrivateChatError::invalid_message;
        }
    }
    // The ADC SID pool reserves zero. Direct callers can supply a Core backed
    // by a generic session registry that does not enforce that reservation.
    if (target == "AAAA") { return PrivateChatError::recipient_unavailable; }
    auto admission=std::get<chat::Directed>(std::move(prepared));
    Message safe{message.type,"MSG",Command::msg,admission.source(),admission.target_key(),{},
        make_msg_parameters(admission.text(), view->flags()),1};
    auto encoded=serialize_msg(safe);
    auto* wire=std::get_if<std::string>(&encoded);
    if (!wire) { return PrivateChatError::invalid_message; }
    auto frame=share_frame<PrivateChatFrame>(PrivateChatFrame::Passkey{},std::move(safe),std::move(*wire));
    return PrivateDelivery(std::move(admission),std::move(frame));
}
std::variant<chat::DispatchReport, chat::Error> PrivateChat::dispatch(const PrivateDelivery& message, const Sink& sink) const {
    if (!sink) { return chat::Error::missing_sink; }
    if (!message.frame()) { return chat::Error::invalid_text; }
    const auto deliver = [&](users::SessionId recipient,const chat::Directed&) {
        return sink(recipient,message.frame());
    };
    return core_.dispatch(message.admission(), std::cref(deliver), policy_);
}
} // namespace dc24h::adc
