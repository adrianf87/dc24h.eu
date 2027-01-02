#include "dc24h/adc/search_routing.hpp"
#include "dc24h/adc/shared_frame.hpp"
#include "dc24h/adc/serializer.hpp"

#include <algorithm>
#include <array>
#include <iterator>

namespace dc24h::adc {
namespace {
SearchRoutingError convert(search::Error error) noexcept {
    switch (error) {
    case search::Error::missing_sender: case search::Error::sender_not_ready: return SearchRoutingError::invalid_state;
    case search::Error::wrong_source: return SearchRoutingError::wrong_source;
    case search::Error::recipient_unavailable: return SearchRoutingError::recipient_unavailable;
    case search::Error::foreign_plan: return SearchRoutingError::foreign_plan;
    case search::Error::missing_sink: return SearchRoutingError::missing_sink;
    default: return SearchRoutingError::invalid_message;
    }
}
SearchRoutingError convert(search::TokenError error) noexcept {
    if (error == search::TokenError::duplicate_token) { return SearchRoutingError::duplicate_token; }
    if (error == search::TokenError::total_limit || error == search::TokenError::owner_limit || error == search::TokenError::id_exhausted ||
        error == search::TokenError::time_exhausted) { return SearchRoutingError::search_limit; }
    if (error == search::TokenError::inactive_search) { return SearchRoutingError::inactive_search; }
    return SearchRoutingError::invalid_message;
}
bool key_field(std::string_view parameter) noexcept { return parameter.starts_with("KY"); }

bool extension_field(std::string_view parameter) noexcept {
    const auto name = parameter.substr(0, 2);
    return name == "GR" || name == "RX" || name == "EX";
}

bool search_modifier(std::string_view parameter) noexcept {
    constexpr std::array<std::string_view, 8> decoded{"AN", "NO", "GE", "LE", "EQ", "TY", "TO", "TR"};
    return !key_field(parameter) && !extension_field(parameter) &&
        std::ranges::find(decoded, parameter.substr(0, 2)) == decoded.end();
}
} // namespace
std::variant<RoutedSearch,SearchRoutingError> SearchRouter::prepare(users::SessionId sender, const Message& message, users::TimePoint now) {
    if (const auto error = core_.validate_sender(sender,message.source ? std::string_view(*message.source) : std::string_view{})) { return convert(*error); }
    auto checked = validate_sch(message);
    if (const auto* error = std::get_if<SchError>(&checked)) {
        return *error == SchError::no_criteria ? SearchRoutingError::no_criteria : SearchRoutingError::invalid_message;
    }
    auto& request = std::get<SchRequest>(checked);
    search::Audience audience;
    if (message.target) {
        audience.scope = message.type == MessageType::echo ? search::Scope::echo : search::Scope::direct;
        audience.target = core_.resolve_target(*message.target);
        if (!audience.target) { return SearchRoutingError::recipient_unavailable; }
    }
    // Finish frame/attempt allocations before publishing any active token.
    // SUDP is optional unless the sender specifically selects supporting peers.
    RoutedSearch::Frames frames;
    frames.grouped = request.grouped_extensions();
    const auto& required = request.selection().required_features;
    const bool requires_sudp = std::ranges::any_of(required, [](std::string_view name) {
        return name == "SUDP" || name == "SUD1";
    });
    const bool unkeyed_allowed = !requires_sudp && std::ranges::any_of(request.message().parameters, key_field);
    const auto prepare_frame = [](Message content) -> SharedSearchFrame {
        auto encoded = serialize(content);
        auto* wire = std::get_if<std::string>(&encoded);
        if (!wire) { return {}; }
        return share_frame<SearchFrame>(SearchFrame::Passkey{}, std::move(content), std::move(*wire));
    };
    if (unkeyed_allowed) {
        auto unkeyed = request.message();
        std::erase_if(unkeyed.parameters, key_field);
        frames.unkeyed = prepare_frame(std::move(unkeyed));
        if (!frames.unkeyed) { return SearchRoutingError::invalid_message; }
    }
    if (frames.grouped && std::ranges::find(required, "SEGA") == required.end()) {
        auto expanded = request.message();
        std::erase_if(expanded.parameters, extension_field);
        for (const auto& extension : request.criteria().extensions) { expanded.parameters.emplace_back("EX").append(extension); }
        std::size_t decoded = 0;
        for (const auto& parameter : expanded.parameters) { decoded += parameter.size(); }
        if (decoded <= max_sch_bytes) {
            if (unkeyed_allowed) {
                frames.expanded = prepare_frame(expanded);
                std::erase_if(expanded.parameters, key_field);
                frames.expanded_unkeyed = prepare_frame(std::move(expanded));
            } else {
                frames.expanded = prepare_frame(std::move(expanded));
            }
        }
    }
    frames.native = prepare_frame(std::move(request.message_));
    if (!frames.native) { return SearchRoutingError::invalid_message; }
    auto attempt = std::make_shared<RoutedSearch::Attempt>();
    if (request.criteria().token) {
        std::optional<std::vector<std::string>> feature_fields;
        if (message.type == MessageType::feature) {
            auto& modifiers = feature_fields.emplace();
            std::ranges::copy_if(message.parameters, std::back_inserter(modifiers), search_modifier);
        }
        auto prepared = core_.start(sender, *message.source, request.criteria(), now, request.selection(), audience,
            std::move(feature_fields));
        if (const auto* error = std::get_if<search::Error>(&prepared)) { return convert(*error); }
        if (const auto* error = std::get_if<search::TokenError>(&prepared)) { return convert(*error); }
        if (std::holds_alternative<search::QueryError>(prepared)) { return SearchRoutingError::invalid_message; }
        return RoutedSearch(std::get<search::ActivePlan>(std::move(prepared)), std::move(frames), std::move(attempt));
    }
    auto prepared = core_.prepare(sender,*message.source,request.criteria(),request.selection(),audience);
    if (const auto* error = std::get_if<search::Error>(&prepared)) { return convert(*error); }
    if (std::holds_alternative<search::QueryError>(prepared)) { return SearchRoutingError::invalid_message; }
    return RoutedSearch(std::get<search::Plan>(std::move(prepared)), std::move(frames), std::move(attempt));
}
bool SearchRouter::cancel(const RoutedSearch& message) noexcept {
    const auto* active = std::get_if<search::ActivePlan>(&message.admission_);
    return active && core_.complete(*active);
}
SearchDispatch SearchRouter::dispatch(const RoutedSearch& routed, const Sink& sink, users::TimePoint now) {
    // Keep the frame, token generation and attempt alive across sink calls.
    const auto message = routed;
    if (!message.frame() || !message.attempt_) { return SearchRoutingError::invalid_message; }
    if (!core_.owns(message.plan())) { return SearchRoutingError::foreign_plan; }
    if (!sink) { return SearchRoutingError::missing_sink; }
    if (message.attempt_->started) { return SearchRoutingError::already_dispatched; }
    message.attempt_->started = true;
    const auto forward = [&](users::SessionId recipient,const search::Plan&) { return sink(recipient, message.frame()); };
    // Reference-wrapper construction guarantees no std::function allocation.
    const search::Core::Sink send(std::cref(forward));
    auto result = std::visit([&](const auto& admission) -> SearchDispatch {
        using T = std::decay_t<decltype(admission)>;
        if constexpr (std::is_same_v<T,search::ActivePlan>) {
            const auto report = core_.dispatch(admission,send,now);
            if (const auto* error = std::get_if<search::Error>(&report)) { return convert(*error); }
            if (const auto* error = std::get_if<search::TokenError>(&report)) { return convert(*error); }
            return std::get<search::DispatchReport>(report);
        } else {
            const auto report = core_.dispatch(admission,send);
            if (const auto* error = std::get_if<search::Error>(&report)) { return convert(*error); }
            return std::get<search::DispatchReport>(report);
        }
    },message.admission_);
    const auto* report = std::get_if<search::DispatchReport>(&result);
    if (!report || report->queued == 0) {
        if (const auto* active = std::get_if<search::ActivePlan>(&message.admission_)) { core_.discard_empty_branch(*active); }
    }
    return result;
}
} // namespace dc24h::adc
