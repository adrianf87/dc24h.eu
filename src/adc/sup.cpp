#include "dc24h/adc/sup.hpp"
#include "dc24h/adc/feature_code.hpp"
#include "dc24h/adc/serializer.hpp"
#include "wire_syntax.hpp"

#include <algorithm>
#include <cassert>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace dc24h::adc {
namespace {
static_assert(max_support_features <= max_parameters);

bool contains(const std::vector<std::string>& features, std::string_view name) noexcept {
    const auto found = std::lower_bound(features.begin(), features.end(), name);
    return found != features.end() && *found == name;
}

template <typename Visitor>
void for_each_reply_feature(const std::vector<std::string>& local, SessionHash hash, const Visitor& visit) {
    const auto selected = hash_feature(hash);
    visit("BASE");
    visit(selected);
    for (const auto& feature : local) {
        if (feature != "BASE" && feature != selected) { visit(feature); }
    }
}

std::optional<SupportError> apply(std::vector<std::string>& candidate, const Message& message) {
    std::optional<std::size_t> positional_count;
    if (message.type != MessageType::hub || message.kind != Command::sup || message.command != "SUP" ||
        message.source || message.target || !message.features.empty() || message.parameters.size() > max_parameters ||
        wire::validate_arguments(Command::sup, message.parameters, positional_count) ||
        (message.positional_count && message.positional_count != positional_count)) {
        return SupportError::invalid_message;
    }
    for (const auto& token : message.parameters) {
        const auto feature = std::string_view(token).substr(2);
        auto position = std::lower_bound(candidate.begin(), candidate.end(), feature);
        const bool present = position != candidate.end() && *position == feature;
        if (token[0] == 'A' && !present) {
            if (candidate.size() == max_support_features) { return SupportError::feature_limit; }
            candidate.insert(position, std::string(feature));
        } else if (token[0] == 'R' && present) { candidate.erase(position); }
    }
    return std::nullopt;
}
} // namespace

std::string_view support_status_code(SupportError error) noexcept {
    switch (error) {
    case SupportError::invalid_sequence: return "244";
    case SupportError::missing_base: case SupportError::session_hash_removed: return "245";
    case SupportError::no_common_hash: return "247";
    default: return "240";
    }
}

SupportNegotiation::SupportNegotiation(SupportPolicy policy) : local_(std::move(policy.features)) {
    if (local_.empty() || local_.size() > max_support_features ||
        !std::all_of(local_.begin(), local_.end(), valid_feature_code)) {
        throw std::invalid_argument("Invalid local SUP feature policy");
    }
    std::sort(local_.begin(), local_.end());
    local_.erase(std::unique(local_.begin(), local_.end()), local_.end());
    if (!contains(local_, "BASE") || !contains(local_, "TIGR")) {
        throw std::invalid_argument("Local SUP policy requires BASE and TIGR");
    }
}

std::optional<SupportError> SupportNegotiation::accept_initial(const Message& sup) {
    if (hash_) { return SupportError::invalid_sequence; }
    std::vector<std::string> candidate;
    if (const auto error = apply(candidate, sup)) { return error; }
    if (!contains(candidate, "BASE")) { return SupportError::missing_base; }
    // Unknown features are retained, but never inferred to be hash algorithms.
    if (!contains(candidate, "TIGR")) { return SupportError::no_common_hash; }
    peer_.swap(candidate);
    hash_ = SessionHash::tiger192;
    return std::nullopt;
}

std::optional<SupportError> SupportNegotiation::update_peer(const Message& sup) {
    if (!hash_) { return SupportError::invalid_sequence; }
    auto candidate = peer_;
    if (const auto error = apply(candidate, sup)) { return error; }
    if (!contains(candidate, "BASE")) { return SupportError::missing_base; }
    if (!contains(candidate, hash_feature(*hash_))) { return SupportError::session_hash_removed; }
    peer_.swap(candidate); // Session hash never changes during a connection.
    return std::nullopt;
}

bool SupportNegotiation::peer_supports(std::string_view feature) const noexcept { return contains(peer_, feature); }

std::optional<Message> SupportNegotiation::initial_reply() const {
    if (!hash_) { return std::nullopt; }
    Message reply{MessageType::info, "SUP", Command::sup, {}, {}, {}, {}, {}};
    reply.parameters.reserve(local_.size());
    for_each_reply_feature(local_, *hash_, [&](std::string_view feature) {
        reply.parameters.emplace_back("AD").append(feature);
    });
    reply.positional_count = reply.parameters.size();
    return reply;
}

std::optional<std::string> SupportNegotiation::initial_reply_line() const {
    const auto reply = initial_reply();
    if (!reply) { return std::nullopt; }
    return std::get<std::string>(serialize(*reply));
}

ProtocolConnection::ProtocolConnection(SupportPolicy policy) : support_(std::move(policy)) {}

ProtocolResult ProtocolConnection::check_support_reply(const Message& message) const noexcept {
    if (message.kind != Command::sup || message.command != "SUP") { return std::nullopt; }
    if (state_.state() == ConnectionState::normal) { return ProtocolError{SupportError::local_update_unsupported}; }
    if (state_.state() == ConnectionState::closing || state_.state() == ConnectionState::disconnected) {
        return ProtocolError{StateError::disconnected};
    }
    if (state_.state() != ConnectionState::protocol) { return ProtocolError{StateError::invalid_state}; }
    const auto hash = support_.selected_hash();
    const auto& local = support_.local_features();
    if (!hash || message.type != MessageType::info || message.source || message.target || !message.features.empty() ||
        message.parameters.size() != local.size() || message.positional_count.value_or(local.size()) != local.size()) {
        return ProtocolError{SupportError::reply_mismatch};
    }
    auto parameter = message.parameters.begin();
    bool matches = true;
    for_each_reply_feature(local, *hash, [&](std::string_view feature) {
        const std::string_view token = *parameter++;
        matches &= token.starts_with("AD") && token.substr(2) == feature;
    });
    if (!matches) { return ProtocolError{SupportError::reply_mismatch}; }
    return std::nullopt;
}

ProtocolResult ProtocolConnection::check_outbound(const Message& message) const {
    if (const auto error = check_support_reply(message)) { return error; }
    if (const auto error = state_.check_outbound(message)) { return ProtocolError{*error}; }
    return std::nullopt;
}

ProtocolResult ProtocolConnection::observe(Direction direction, const Message& message) {
    static_assert(std::is_nothrow_move_assignable_v<SupportNegotiation>);
    if (direction == Direction::to_client) {
        if (const auto error = check_support_reply(message)) { return error; }
        if (const auto error = state_.observe(direction, message)) { return ProtocolError{*error}; }
        return std::nullopt;
    }
    if (message.kind != Command::sup || message.command != "SUP") {
        if (const auto error = state_.observe(direction, message)) { return ProtocolError{*error}; }
        return std::nullopt;
    }
    const auto phase = state_.state();
    if (phase == ConnectionState::closing || phase == ConnectionState::disconnected) {
        return ProtocolError{StateError::disconnected};
    }
    if (phase != ConnectionState::protocol && phase != ConnectionState::normal) {
        return ProtocolError{StateError::invalid_state};
    }
    auto candidate = support_;
    const auto support_error = phase == ConnectionState::protocol ? candidate.accept_initial(message) :
                                                                  candidate.update_peer(message);
    if (support_error) { return ProtocolError{*support_error}; }
    if (const auto error = state_.observe(direction, message)) { return ProtocolError{*error}; }
    if (phase == ConnectionState::protocol) {
        // The owned machine has just accepted its first HSUP; approval is guaranteed.
        const auto error = state_.approve_protocol();
        assert(!error);
        (void)error;
    }
    support_ = std::move(candidate);
    return std::nullopt;
}

} // namespace dc24h::adc
