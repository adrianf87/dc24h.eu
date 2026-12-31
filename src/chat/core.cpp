#include "dc24h/chat/core.hpp"
#include "dc24h/text/public_text.hpp"

namespace dc24h::chat {
std::optional<Error> Core::validate_sender(users::SessionId sender, std::string_view source) const noexcept {
    const auto* model=sessions_.find(sender);
    if (!model) { return Error::missing_sender; }
    if (!model->ready() || !model->identity()) { return Error::sender_not_ready; }
    if (source!=model->identity()->sid()) { return Error::wrong_source; }
    return {};
}
std::variant<Broadcast, Error> Core::prepare(users::SessionId sender, std::string_view source,
        std::string_view text, std::optional<bool> third_person) const {
    if (const auto error=validate_sender(sender,source)) { return *error; }
    if(sessions_.find(sender)->chat_mute().public_chat){return Error::muted;}
    if (!text::valid_chat_text(text)) { return Error::invalid_text; }
    return Broadcast(domain_,sender,source,text,third_person,sessions_.ready_users());
}
std::variant<DispatchReport, Error> Core::dispatch(const Broadcast& message, const Sink& sink, const Policy& policy) const {
    if (message.domain_!=domain_) { return Error::foreign_plan; }
    if (const auto error=validate_sender(message.sender(),message.source())) { return *error; }
    if(sessions_.find(message.sender())->chat_mute().public_chat){return Error::muted;}
    if (!sink) { return Error::missing_sink; }
    if (const auto error = policy.check(Scope::public_chat, message.text().size(), message.third_person().value_or(false))) {
        return *error == PolicyError::text_limit ? Error::text_limit : Error::disabled;
    }
    DispatchReport report;
    for (const auto id:message.recipients()) {
        const auto* model=sessions_.find(id);
        if (!model || !model->ready()) { ++report.unavailable;continue; }
        if (sink(id,message)) { ++report.queued; }
        else { ++report.refused; }
    }
    return report;
}
std::variant<Directed, Error> Core::prepare_direct(users::SessionId sender, std::string_view source,
        std::string_view target, std::string_view text, std::optional<bool> third_person, bool echo) const {
    if (const auto error=validate_sender(sender,source)) { return *error; }
    if(sessions_.find(sender)->chat_mute().private_chat){return Error::muted;}
    if (!text::valid_chat_text(text)) { return Error::invalid_text; }
    const auto* model=sessions_.by_sid(target);
    if (!model || !model->ready() || !model->identity()) { return Error::recipient_unavailable; }
    return Directed(domain_,sender,model->id(),source,target,text,third_person,echo);
}
std::variant<DispatchReport, Error> Core::dispatch(const Directed& message, const DirectedSink& sink, const Policy& policy) const {
    if (!message.attempt_ || message.attempt_->domain != domain_) { return Error::foreign_plan; }
    if (!sink) { return Error::missing_sink; }
    if (std::exchange(message.attempt_->consumed, true)) { return Error::already_consumed; }
    if (const auto error=validate_sender(message.sender(),message.source())) { return *error; }
    if(sessions_.find(message.sender())->chat_mute().private_chat){return Error::muted;}
    if (const auto error = policy.check(Scope::private_chat, message.text().size(), message.third_person().value_or(false))) {
        return *error == PolicyError::text_limit ? Error::text_limit : Error::disabled;
    }
    const auto* target=sessions_.find(message.target());
    if (!target || !target->ready() || !target->identity() || target->identity()->sid()!=message.target_key()) {
        return Error::recipient_unavailable; // No echo or rerouting to a replacement lifetime.
    }
    DispatchReport report;
    for (const auto recipient:message.recipients()) {
        const auto* model=sessions_.find(recipient);
        if (!model || !model->ready()) { ++report.unavailable;continue; }
        if (sink(recipient,message)) { ++report.queued; }
        else { ++report.refused; }
    }
    return report;
}
} // namespace dc24h::chat
