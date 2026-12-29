#include "dc24h/adc/inf.hpp"
#include "dc24h/adc/feature_code.hpp"
#include "dc24h/text/public_text.hpp"
#include "dc24h/users/connectivity.hpp"

#include "dc24h/platform/inet.hpp"

#include <algorithm>
#include <bitset>
#include <cstring>
#include <set>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace dc24h::adc {
namespace {
constexpr std::int64_t bot_type = 1, registered_type = 2, operator_type = 4, super_user_type = 8, owner_type = 16;

std::int64_t admitted_client_type(accounts::Role role) noexcept {
    using accounts::Role;
    switch (role) {
    case Role::guest: case Role::pinger: return 0;
    case Role::registered: case Role::vip: return registered_type;
    case Role::moderator: case Role::operator_: return registered_type | operator_type;
    case Role::administrator: return registered_type | operator_type | super_user_type;
    case Role::owner: return registered_type | operator_type | owner_type;
    }
    return 0;
}

bool numeric_field(std::string_view name) noexcept {
    constexpr std::string_view names[]{"U4", "U6", "SS", "SF", "US", "DS", "SL", "AS", "AM", "HN", "HR", "HO", "CT", "AW", "FS"};
    return std::find(std::begin(names), std::end(names), name) != std::end(names);
}
std::size_t text_limit(std::string_view name) noexcept {
    if (name == "NI") { return max_nick_bytes; }
    if (name == "DE" || name == "RF") { return 2048; }
    if (name == "EM") { return 254; }
    if (name == "AP" || name == "VE") { return 128; }
    if (name == "LO") { return 64; }
    return 0;
}
bool valid_features(std::string_view text) {
    std::set<std::string_view> seen;
    while (!text.empty()) {
        const auto comma = text.find(',');
        const auto name = text.substr(0, comma);
        if (!valid_feature_code(name) || !seen.insert(name).second || seen.size() > max_support_features) { return false; }
        if (comma == std::string_view::npos) { return true; }
        text.remove_prefix(comma+1);
        if (text.empty()) { return false; }
    }
    return false;
}
InfError inf_identity_error(IdentityError error) noexcept {
    switch (error) {
    case IdentityError::invalid_cid: return InfError::invalid_cid;
    case IdentityError::invalid_pid: return InfError::invalid_pid;
    case IdentityError::mismatch: return InfError::cid_mismatch;
    case IdentityError::unsupported_hash: return InfError::unsupported_hash;
    case IdentityError::crypto_unavailable: return InfError::crypto_unavailable;
    }
    return InfError::invalid_message;
}
} // namespace

Message command_bot_information(Sid source, std::string_view cid, std::string_view nickname,
                                std::string_view description) {
    Message result{MessageType::broadcast, "INF", Command::inf, source.str(), {}, {}, {}, 0};
    result.parameters.emplace_back("ID").append(cid);
    result.parameters.emplace_back("NI").append(nickname);
    if (!description.empty()) { result.parameters.emplace_back("DE").append(description); }
    result.parameters.emplace_back("CT" + std::to_string(bot_type | admitted_client_type(accounts::Role::owner)));
    return result;
}

std::string_view inf_status_code(InfError error) noexcept {
    switch (error) {
    case InfError::invalid_pid: case InfError::cid_mismatch: return "227";
    case InfError::invalid_nick: return "221";
    case InfError::invalid_ip: return "246";
    case InfError::unsupported_hash: return "247";
    case InfError::crypto_unavailable: return "210";
    default: return "243";
    }
}
std::optional<std::string_view> ClientInfo::field(std::string_view name) const noexcept {
    const auto found = fields_.find(name);
    if (found == fields_.end()) { return std::nullopt; }
    return found->second;
}
std::optional<std::int64_t> ClientInfo::integer(std::string_view name) const noexcept {
    if (!numeric_field(name)) { return std::nullopt; }
    const auto value = field(name);
    return value ? parse_integer(*value) : std::nullopt;
}
std::optional<std::int64_t> ClientInfo::public_udp_port(std::string_view name) const noexcept {
    if (name != "U4" && name != "U6") { return std::nullopt; }
    const auto port = integer(name);
    if (!port || *port == 0) { return port; }
    const bool ipv4 = name == "U4";
    const auto address = fields_.find(ipv4 ? "I4" : "I6");
    const auto family = ipv4 ? users::AddressFamily::ipv4 : users::AddressFamily::ipv6;
    if (address == fields_.end() || !users::public_address(address->second, family)) { return 0; }
    return port;
}
std::size_t ClientInfo::bytes() const noexcept {
    std::size_t count = 0;
    for (const auto& [name, value] : fields_) { count += name.size()+value.size(); }
    return count;
}
std::optional<std::string> ClientInfo::public_parameter(std::string_view name) const {
    const auto value = field(name);
    if (name == "CT") {
        const auto type = admitted_client_type(authenticated_role_);
        if (type != 0) {
            const auto client_type = value ? parse_integer(*value).value_or(0) : 0;
            return "CT" + std::to_string(type | (client_type & bot_type));
        }
    }
    if (name == "DE" && admitted_client_type(authenticated_role_) == registered_type) {
        std::string parameter("DE🔒");
        if (value) {
            parameter.push_back(' ');
            parameter.append(*value);
        }
        return parameter;
    }
    if (!value) { return std::nullopt; }
    std::string parameter(name);
    // Some clients use SU and the port alone to choose UDP. Send an explicit
    // zero so they fall back to DRES with a missing or unusable address.
    parameter.append(public_udp_port(name) == 0 ? std::string_view("0") : *value);
    return parameter;
}
Message ClientInfo::public_message(Sid source) const {
    Message result{MessageType::broadcast, "INF", Command::inf, source.str(), {}, {}, {}, 0};
    for (const auto& [name, value] : fields_) {
        if (name == "CT" || name == "DE" || name == "U4" || name == "U6") {
            result.parameters.push_back(std::move(*public_parameter(name)));
        } else {
            result.parameters.push_back(name + value);
        }
    }
    for (const auto* name : {"CT", "DE"}) {
        if (!field(name)) {
            if (auto added = public_parameter(name)) { result.parameters.push_back(std::move(*added)); }
        }
    }
    return result;
}
InfValidator::InfValidator(std::string_view peer_address) : family_(AF_INET) {
    if (peer_address.size() > INET6_ADDRSTRLEN || peer_address.find('\0') != std::string_view::npos) {
        throw std::invalid_argument("Invalid numeric INF peer address");
    }
    const std::string text(peer_address);
    if (inet_pton(AF_INET, text.c_str(), address_.data()) == 1) { return; }
    family_ = AF_INET6;
    if (inet_pton(AF_INET6, text.c_str(), address_.data()) != 1) {
        throw std::invalid_argument("Invalid numeric INF peer address");
    }
    const std::array<unsigned char, 12> mapped{0,0,0,0,0,0,0,0,0,0,255,255};
    if (std::equal(mapped.begin(), mapped.end(), address_.begin())) {
        std::copy_n(address_.begin()+12, 4, address_.begin());
        family_ = AF_INET;
    }
}

std::variant<ClientInfo, InfError> InfValidator::validate(const Message& message, Sid source,
    SessionHash hash, const ClientInfo* previous, InfFieldFailure* failure) const {
    if (failure) { *failure = {}; }
    const auto fail_field = [failure](InfError error, std::string_view name) {
        if (failure) { *failure = {{name[0], name[1]}, error == InfError::missing_identity}; }
        return error;
    };
    if (message.command != "INF" || message.kind != Command::inf || message.type != MessageType::broadcast ||
        message.target || !message.features.empty() || message.positional_count.value_or(0) != 0 ||
        message.parameters.size() > max_parameters) {
        return InfError::invalid_message;
    }
    if (source.value() == 0 || !message.source || Sid::parse(*message.source) != source ||
        (previous && previous->source() != source)) { return InfError::wrong_source; }
    if (hash != SessionHash::tiger192) { return InfError::unsupported_hash; }
    auto candidate = previous ? *previous : ClientInfo(source);
    std::bitset<26*36> seen;
    std::string_view pid;
    for (const auto& token : message.parameters) {
        if (token.size() > max_frame_bytes) { return InfError::field_limit; }
        const auto parameter = parse_named_parameter(token);
        if (!parameter) { return InfError::invalid_message; }
        const auto [name, value] = *parameter;
        const auto second = name[1] >= 'A' ? name[1]-'A' : name[1]-'0'+26;
        const auto index = static_cast<std::size_t>((name[0]-'A')*36+second);
        if (seen.test(index)) { return fail_field(InfError::duplicate_field, name); }
        seen.set(index);
        if (name == "PD") {
            if (previous) { return fail_field(InfError::unexpected_pid, name); }
            pid = value; // Borrow only; never insert into public metadata.
            continue;
        }
        if (name == "ID") {
            if (!TigerCid::parse(value)) { return fail_field(InfError::invalid_cid, name); }
            if (previous && previous->field("ID") != value) { return fail_field(InfError::immutable_identity, name); }
        } else if (numeric_field(name)) {
            if (!value.empty()) {
                const auto number = parse_integer(value);
                if (!number || *number < 0 || ((name == "U4" || name == "U6") && *number > 65535) ||
                    (name == "AW" && *number > 2)) { return fail_field(InfError::invalid_integer, name); }
                if (name == "CT" && *number > bot_type) { return fail_field(InfError::privilege_claim, name); }
            }
        } else if (name == "I4" || name == "I6") {
            if (!value.empty()) {
                const int family = name == "I4" ? AF_INET : AF_INET6;
                std::array<unsigned char, 16> supplied{};
                if (family != family_ || value.size() >= INET6_ADDRSTRLEN || value.find('\0') != std::string_view::npos ||
                    inet_pton(family, std::string(value).c_str(), supplied.data()) != 1) { return InfError::invalid_ip; }
                const auto length = family == AF_INET ? 4U : 16U;
                const bool unspecified = std::all_of(supplied.begin(), supplied.begin()+length,
                                                    [](auto byte) { return byte == 0; });
                if (!unspecified && !std::equal(supplied.begin(), supplied.begin()+length, address_.begin())) {
                    return InfError::invalid_ip;
                }
                char normalized[INET6_ADDRSTRLEN]{};
                if (!inet_ntop(family, address_.data(), normalized, sizeof(normalized))) { return InfError::invalid_ip; }
                candidate.fields_[std::string(name)] = normalized;
                continue;
            }
        } else if (name == "SU") {
            if (!value.empty() && (value.size() > max_support_features*5-1 || !valid_features(value))) {
                return fail_field(InfError::invalid_features, name);
            }
        } else {
            const auto limit = text_limit(name);
            if (limit == 0) { continue; } // Unknown fields are ignored, never forwarded.
            if (value.size() > limit) { return fail_field(InfError::field_limit, name); }
            if (!value.empty() && !text::valid_public_text(value, name == "NI")) {
                return fail_field(name == "NI" ? InfError::invalid_nick : InfError::invalid_text, name);
            }
        }
        if (value.empty()) { candidate.fields_.erase(std::string(name)); }
        else { candidate.fields_[std::string(name)] = value; }
    }
    if (candidate.bytes() > max_info_bytes) { return InfError::field_limit; }
    if (!candidate.field("ID")) { return fail_field(InfError::missing_identity, "ID"); }
    if (!candidate.field("NI")) { return fail_field(InfError::missing_identity, "NI"); }
    if (!previous) {
        if (pid.empty()) { return fail_field(InfError::missing_identity, "PD"); }
        const auto identity = verify_tiger_identity(*candidate.field("ID"), pid, hash);
        if (const auto* error = std::get_if<IdentityError>(&identity)) { return inf_identity_error(*error); }
        candidate.identity_ = std::get<VerifiedIdentity>(identity);
    }
    return candidate;
}

std::string InfValidator::peer_ip_parameter() const {
    char normalized[INET6_ADDRSTRLEN]{};
    if (!inet_ntop(family_, address_.data(), normalized, sizeof(normalized))) {
        throw std::logic_error("Invalid normalized INF peer address");
    }
    return std::string(family_ == AF_INET ? "I4" : "I6").append(normalized);
}

ClientSession::ClientSession(std::shared_ptr<SidPool> pool, std::string_view peer_address, SupportPolicy policy)
    : session_(std::move(pool), std::move(policy)), validator_(peer_address) {}

namespace {
ClientSessionResult check_public_inf(ConnectionState state, const Message& message) {
    if (state == ConnectionState::disconnected) { return ClientSessionError{StateError::disconnected}; }
    if (message.kind != Command::inf || message.command != "INF") { return std::nullopt; }
    if (state == ConnectionState::closing) { return ClientSessionError{StateError::disconnected}; }
    for (const auto& token : message.parameters) {
        const auto field = parse_named_parameter(token);
        if (field && field->name == "PD") { return ClientSessionError{InfError::unexpected_pid}; }
    }
    return std::nullopt;
}
} // namespace

ClientSessionResult ClientSession::check_outbound(const Message& message) const {
    if (const auto error = check_public_inf(state(), message)) { return error; }
    if (const auto error = session_.check_outbound(message)) {
        return std::visit([](auto value) -> ClientSessionError { return value; }, *error);
    }
    return std::nullopt;
}

ClientSessionResult ClientSession::check_inbound_inf(const Message& message) const {
    const auto error = session_.check_inbound_state(message);
    if (!error) { return std::nullopt; }
    // Keep the INF diagnostics for malformed headers and foreign SIDs.
    if (*error == StateError::wrong_source) { return ClientSessionError{InfError::wrong_source}; }
    if (*error == StateError::invalid_type) { return ClientSessionError{InfError::invalid_message}; }
    return ClientSessionError{*error};
}

ClientSessionResult ClientSession::observe(Direction direction, const Message& message, InfFieldFailure* failure) {
    if (failure) { *failure = {}; }
    if (session_.state() == ConnectionState::disconnected) { return ClientSessionError{StateError::disconnected}; }
    if (direction == Direction::to_client) {
        if (const auto error = check_public_inf(state(), message)) { return error; }
    } else if (message.kind == Command::inf && message.command == "INF") {
        if (const auto error = check_inbound_inf(message)) { return error; }
        auto candidate = validator_.validate(message, *Sid::parse(session_.sid()),
                                             *support().selected_hash(), info_ ? &*info_ : nullptr, failure);
        if (const auto* error = std::get_if<InfError>(&candidate)) { return ClientSessionError{*error}; }
        if (const auto error = session_.observe(direction, message)) {
            return std::visit([](auto value) -> ClientSessionError { return value; }, *error);
        }
        commit_update(std::get<ClientInfo>(std::move(candidate)));
        return std::nullopt;
    }
    if (const auto error = session_.observe(direction, message)) {
        return std::visit([](auto value) -> ClientSessionError { return value; }, *error);
    }
    if (session_.state() == ConnectionState::disconnected) { info_.reset(); }
    return std::nullopt;
}
std::variant<ClientInfo, ClientSessionError> ClientSession::prepare_update(const Message& message, InfFieldFailure* failure) const {
    if (state() != ConnectionState::normal) { return ClientSessionError{StateError::invalid_state}; }
    if (!info_) { return ClientSessionError{InfError::missing_identity}; }
    const auto sid = Sid::parse(session_.sid());
    const auto hash = support().selected_hash();
    if (!sid || !hash) { return ClientSessionError{StateError::invalid_sequence}; }
    auto candidate = validator_.validate(message,*sid,*hash,&*info_,failure);
    if (const auto* error = std::get_if<InfError>(&candidate)) { return ClientSessionError{*error}; }
    return std::get<ClientInfo>(std::move(candidate));
}
void ClientSession::commit_update(ClientInfo info) noexcept {
    static_assert(std::is_nothrow_move_assignable_v<std::optional<ClientInfo>>);
    info_ = std::move(info);
}
ClientSessionResult ClientSession::approve_identity(IdentityMode mode) noexcept {
    if (session_.state() == ConnectionState::disconnected) { return ClientSessionError{StateError::disconnected}; }
    if (!info_) { return ClientSessionError{InfError::missing_identity}; }
    if (const auto error = session_.approve_identity(mode)) { return ClientSessionError{*error}; }
    return std::nullopt;
}
StateResult ClientSession::approve_password(accounts::Role role) noexcept {
    if (!accounts::account_role(role)) { return StateError::invalid_sequence; }
    if (const auto error = session_.approve_password()) { return error; }
    info_->authenticated_role_ = role;
    return std::nullopt;
}
void ClientSession::disconnect() noexcept { session_.disconnect(); info_.reset(); }
} // namespace dc24h::adc
