#include "dc24h/adc/result_routing.hpp"
#include "dc24h/adc/shared_frame.hpp"
#include "dc24h/adc/serializer.hpp"
#include "res_fields.hpp"

namespace dc24h::adc {
namespace {
ResultRoutingError convert(search::Error error) noexcept {
    return error == search::Error::wrong_source ? ResultRoutingError::wrong_source : ResultRoutingError::invalid_state;
}
} // namespace
std::variant<RoutedResult, ResultRoutingError> ResultRouter::prepare(
    users::SessionId sender, const Message& message, users::TimePoint now) {
    if (const auto error = core_.validate_sender(sender, message.source ? std::string_view(*message.source) : std::string_view{})) {
        return convert(*error);
    }
    const auto checked = detail::checked_res_token(message);
    const auto* token = std::get_if<detail::ResToken>(&checked);
    if (!token) { return ResultRoutingError::invalid_message; }
    const auto recipient = core_.resolve_target(*message.target);
    if (!recipient) { return ResultRoutingError::recipient_unavailable; }
    std::optional<search::ActiveSearch> active;
    if (!token->value.empty()) {
        active = core_.find_search(*recipient, token->value, now);
        if (!active) { return ResultRoutingError::inactive_search; }
    }
    auto encoded = serialize(message);
    auto* wire = std::get_if<std::string>(&encoded);
    if (!wire) { return ResultRoutingError::invalid_message; }
    auto frame = share_frame<ResultFrame>(ResultFrame::Passkey{}, message, std::move(*wire));
    const auto retained_token = active ? detail::res_token_at(frame->message(), token->parameter) : std::string_view{};
    return RoutedResult(domain_, sender, *recipient, std::move(frame), retained_token, active,
                        std::make_shared<RoutedResult::Attempt>());
}
ResultDispatch ResultRouter::dispatch(const RoutedResult& result, const Sink& sink, users::TimePoint now) {
    if (result.domain_ != domain_) { return ResultRoutingError::foreign_plan; }
    if (!result.frame_ || !result.attempt_) { return ResultRoutingError::invalid_message; }
    if (!sink) { return ResultRoutingError::missing_sink; }
    if (result.attempt_->started) { return ResultRoutingError::already_dispatched; }
    result.attempt_->started = true;
    const auto& message = result.frame_->message();
    if (const auto error = core_.validate_sender(result.sender_, *message.source)) { return convert(*error); }
    if (core_.resolve_target(*message.target) != result.recipient_) { return ResultRoutingError::recipient_unavailable; }
    if (result.search_ &&
        core_.find_search(result.recipient_, result.token_, now) != result.search_) {
        return ResultRoutingError::inactive_search;
    }
    // Result receipt never renews/completes a search: other responses may follow.
    const auto frame = result.frame_;
    search::DispatchReport report;
    if (sink(result.recipient_, frame)) { report.queued = 1; }
    else { report.refused = 1; }
    return report;
}
} // namespace dc24h::adc
