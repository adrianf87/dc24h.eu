#include "output.hpp"

#include <iterator>

namespace dc24h::adc {
using namespace login_detail;
using admin::HubCommand;
using logging::JsonCategory;

namespace {
bool valid_sudp_key(std::string_view key) noexcept {
    constexpr std::string_view base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    constexpr std::string_view final_symbols = "AEIMQUY4";
    // A 16-byte key has 26 Base32 symbols. The two unused bits must be zero.
    return key.size() == 26 && key.find_first_not_of(base32) == key.npos &&
        final_symbols.find(key.back()) != final_symbols.npos;
}
} // namespace

bool LoginHub::set_search_permissions(Id id, search::Permissions permissions) noexcept {
    const auto found = peers_.find(id);
    if (found == peers_.end() || !found->second->lifecycle.ready()) { return false; }
    auto& peer = *found->second;
    if (peer.search_permissions.queries && !permissions.queries) { (void)search_.forget_searches(peer.lifecycle.id()); }
    peer.search_permissions = permissions;
    return true;
}
bool LoginHub::admit_search(Peer& peer, const Message& message, search::Operation operation, users::TimePoint now, search::Attempt& attempt) {
    std::string_view code = "100", description;
    if (operation == search::Operation::query && feature_restricted(peer, bans::Feature::search)) {
        code = "125";
        description = "Search is temporarily restricted for this account";
    } else if (const auto error = search::authorize(limits_.search,peer.search_permissions,operation)) {
        code = "125";
        description = *error == search::PermissionError::disabled ? "Search operation is disabled" : "Search operation not permitted";
    } else if (!peer.search_guard.admit(operation,message_bytes(message),now)) {
        description = "Search rate limit exceeded";
        attempt.outcome(search::Outcome::rate_limited);
    } else if (operation == search::Operation::result && limits_.search.require_result_token &&
        std::none_of(message.parameters.begin(),message.parameters.end(),[](const auto& value){return value.starts_with("TO");})) {
        description = "Search result token required";
    } else { return true; }
    if (peer.search_guard.notice(now)) {
        const auto command = std::string(1,static_cast<char>(message.type)) + message.command;
        (void)enqueue(peer,localized_status(*StatusCode::parse(code),description,command));
    }
    return false;
}
void LoginHub::receive_result(Id id, const Message& message, users::TimePoint now, search::Attempt& attempt) {
    auto& peer = *peers_.at(id);
    try {
        const auto command = std::string(1, static_cast<char>(message.type)) + "RES";
        const auto refuse = [&](ResultRoutingError error) {
            switch (error) {
            case ResultRoutingError::invalid_state: reject(peer,"244",command); break;
            case ResultRoutingError::wrong_source: reject(peer,"240",command); break;
            case ResultRoutingError::recipient_unavailable:
                attempt.delivery(0,1,0);
                (void)enqueue(peer,localized_status(*StatusCode::parse("140"),"Search result recipient unavailable",command)); break;
            case ResultRoutingError::inactive_search:
                (void)enqueue(peer,localized_status(*StatusCode::parse("100"),"Search result token is not active",command)); break;
            case ResultRoutingError::invalid_message:
                (void)enqueue(peer,localized_status(*StatusCode::parse("100"),"Invalid search result",command)); break;
            default:
                attempt.outcome(search::Outcome::error);
                force_close_for_output(peer, users::CloseCause::internal_error); break;
            }
        };
        if (!admit_search(peer,message,search::Operation::result,now,attempt)) { return; }
        auto prepared = result_router_.prepare(peer.lifecycle.id(),message,now);
        if (const auto* error = std::get_if<ResultRoutingError>(&prepared)) { refuse(*error); return; }
        bool recipient_limited = false;
        const auto bytes = message_bytes(message);
        const auto enqueue_result = [&](users::SessionId recipient, const SharedResultFrame& frame) {
            const auto found = peers_.find(recipient.value());
            if (found == peers_.end()) { return false; }
            if (!found->second->search_guard.admit(search::Operation::incoming_result,bytes,now)) { recipient_limited = true; return false; }
            try {
                if (enqueue_shared(*found->second,frame)) { return true; }
            } catch (const std::bad_alloc&) {
                found->second->search_guard.refund(search::Operation::incoming_result,bytes);
                force_close_for_output(*found->second, users::CloseCause::internal_error);
                return false;
            }
            found->second->search_guard.refund(search::Operation::incoming_result,bytes);
            return false;
        };
        const ResultRouter::Sink sink(std::cref(enqueue_result));
        const auto report = result_router_.dispatch(std::get<RoutedResult>(prepared), sink, now);
        if (const auto* error = std::get_if<ResultRoutingError>(&report)) { refuse(*error); }
        else {
            const auto& count=std::get<search::DispatchReport>(report);
            attempt.outcome(recipient_limited?search::Outcome::recipient_limited:search::Outcome::routed);
            attempt.delivery(count.queued,count.unavailable,count.refused);
            if(recipient_limited && peer.search_guard.notice(now)) {
                (void)enqueue(peer,localized_status(*StatusCode::parse("100"),"Search recipient rate limit exceeded",command));
            }
        }
    } catch (const std::bad_alloc&) {
        attempt.outcome(search::Outcome::error);
        force_close_for_output(peer, users::CloseCause::internal_error);
    }
}
void LoginHub::receive_search(Id id, const Message& message, users::TimePoint now, search::Attempt& attempt) {
    auto& peer = *peers_.at(id);
    try {
        if (!admit_search(peer,message,search::Operation::query,now,attempt)) { return; }
        const auto command = std::string(1, static_cast<char>(message.type)) + "SCH";
        const auto sudp_parameter = [](std::string_view parameter) { return parameter.starts_with("KY"); };
        const auto key = std::ranges::find_if(message.parameters, sudp_parameter);
        const bool protected_search = key != message.parameters.end();
        if (protected_search) {
            if (!valid_sudp_key(std::string_view(*key).substr(2)) ||
                std::find_if(std::next(key), message.parameters.end(), sudp_parameter) != message.parameters.end()) {
                (void)enqueue(peer, localized_status(*StatusCode::parse("100"), "Invalid search query", command));
                return;
            }
            if (peer.lifecycle.transport() != users::Transport::adcs) {
                (void)enqueue(peer, localized_status(*StatusCode::parse("125"), "SUDP search requires ADCS", command));
                return;
            }
        }
        auto result = search_router_.prepare(peer.lifecycle.id(),message,now);
        if (const auto* error = std::get_if<SearchRoutingError>(&result)) {
            switch (*error) {
            case SearchRoutingError::no_criteria: attempt.outcome(search::Outcome::ignored);return;
            case SearchRoutingError::invalid_state: reject(peer,"244",command); return;
            case SearchRoutingError::wrong_source: reject(peer,"240",command); return;
            case SearchRoutingError::recipient_unavailable:
                attempt.delivery(0,1,0);
                (void)enqueue(peer,localized_status(*StatusCode::parse("140"),"Search recipient unavailable",command)); return;
            case SearchRoutingError::duplicate_token:
                (void)enqueue(peer,localized_status(*StatusCode::parse("100"),"Search token already active",command)); return;
            case SearchRoutingError::search_limit:
                (void)enqueue(peer,localized_status(*StatusCode::parse("100"),"Active search limit reached",command)); return;
            default: (void)enqueue(peer,localized_status(*StatusCode::parse("100"),"Invalid search query",command)); return;
            }
        }
        const auto& routed = std::get<RoutedSearch>(result);
        const auto enqueue_search = [&](users::SessionId recipient, const SharedSearchFrame&) {
            const auto found = peers_.find(recipient.value());
            if (found == peers_.end()) { return false; }
            auto& target = *found->second;
            const auto& features = target.lifecycle.user()->profile().data().features;
            const bool accepts_key = !protected_search || (target.lifecycle.transport() == users::Transport::adcs &&
                std::ranges::any_of(features, [](std::string_view name) { return name == "SUDP" || name == "SUD1"; }));
            const auto& packet = routed.recipient_frame(accepts_key, std::ranges::find(features, "SEGA") != features.end());
            if (!packet) { return false; }
            try { return enqueue_shared(target, packet); }
            catch (const std::bad_alloc&) {
                force_close_for_output(target, users::CloseCause::internal_error);
                return false;
            }
        };
        const SearchRouter::Sink sink(std::cref(enqueue_search));
        const auto report = search_router_.dispatch(routed, sink, now);
        if (std::holds_alternative<SearchRoutingError>(report)) {
            attempt.outcome(search::Outcome::error);
            (void)search_router_.cancel(routed);
            force_close_for_output(peer, users::CloseCause::internal_error);
        } else {
            const auto& count=std::get<search::DispatchReport>(report);
            if (protected_search && count.queued == 0) {
                (void)enqueue(peer, localized_status(*StatusCode::parse("140"), "Search result recipient unavailable", command));
            } else {
                attempt.outcome(search::Outcome::routed);
            }
            attempt.delivery(count.queued,count.unavailable,count.refused,count.canceled);
        }
    } catch (const std::bad_alloc&) {
        attempt.outcome(search::Outcome::error);
        force_close_for_output(peer, users::CloseCause::internal_error);
    }
}

} // namespace dc24h::adc
