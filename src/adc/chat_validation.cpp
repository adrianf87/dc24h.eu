#include "dc24h/adc/chat_validation.hpp"
#include "dc24h/text/public_text.hpp"
#include "wire_syntax.hpp"

namespace dc24h::adc {
ChatValidationResult validate_chat(const chat::Core& core, users::SessionId sender, const Message& message, const chat::Policy& policy) {
    chat::validate_policy(policy);
    if (message.command != "MSG" || message.kind != Command::msg || message.parameters.empty() ||
        message.parameters.size() > max_parameters || (message.positional_count && *message.positional_count != 1)) {
        return ChatValidationError::invalid_message;
    }
    const std::string_view payload = message.parameters.front();
    if (payload.empty() || payload.size() > text::max_chat_text_bytes) { return ChatValidationError::invalid_text; }
    // The codec checks decoded UTF-8/NFC and controls while measuring the wire
    // size. Check the text separately only to classify a rejected object.
    const auto classify_rejection = [payload](ChatValidationError error) {
        return text::valid_chat_text(payload) ? error : ChatValidationError::invalid_text;
    };
    const bool directed = wire::with_target(message.type);
    const bool routed = directed || message.type == MessageType::broadcast || message.type == MessageType::feature;
    const auto source = routed && message.source ? Sid::parse(*message.source) : std::nullopt;
    if (routed && (!source || source->value() == 0)) { return classify_rejection(ChatValidationError::invalid_sid); }
    if (directed && (!message.target || !Sid::parse(*message.target))) {
        return classify_rejection(ChatValidationError::invalid_sid);
    }
    const auto checked = validate_msg(message);
    const auto* view = std::get_if<MsgView>(&checked);
    if (!view) { return classify_rejection(ChatValidationError::invalid_message); }
    if (!routed) { return ChatValidationError::unsupported_type; }
    if (const auto error = core.validate_sender(sender, *message.source)) {
        return *error == chat::Error::wrong_source ? ChatValidationError::wrong_source : ChatValidationError::invalid_state;
    }
    if (message.type == MessageType::feature) { return ChatValidationError::unsupported_type; }
    if (view->private_group) {
        if (!directed) { return ChatValidationError::private_broadcast; }
        if (view->private_group != source) { return ChatValidationError::unsupported_group; }
    }
    if (view->text.size() > policy.max_text_bytes) { return ChatValidationError::text_limit; }
    if ((message.type == MessageType::broadcast && !policy.public_enabled) ||
        (directed && !policy.private_enabled) ||
        (view->third_person.value_or(false) && !policy.actions_enabled)) { return ChatValidationError::disabled; }
    return *view;
}
} // namespace dc24h::adc
