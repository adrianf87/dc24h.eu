#include "login/internal.hpp"
#include "login/welcome.hpp"
#include "dc24h/security/limits.hpp"

namespace dc24h::adc {
using namespace login_detail;

LoginHub::LoginHub(LoginLimits limits, logging::EventSink* logger, TransportObserver transport_changed)
    : limits_(limits), logger_(logger), authentication_limiter_(limits.authentication_limits),
    pool_(std::make_shared<SidPool>(limits.command_bot ? CommandBot::sid_value - 1 : max_sid_value)),
    bot_(limits.command_bot ? std::make_unique<CommandBot>(limits.hub_profile) : nullptr),
    transport_changed_(std::move(transport_changed)),
    sessions_(limits.users.bounded_by(limits.connections), [this](users::SessionId id) {
        // Later admissions omit closing users from their snapshots.
        auto& peer = *peers_.at(id.value());
        if (!peer.departure_cutoff) {
            peer.departure_cutoff = last_publication_;
            peer.public_inf.reset();
            (void)search_.forget_searches(id);
        }
        if (transport_changed_) { transport_changed_(id); }
    }), kick_core_(sessions_,limits.roles), mute_core_(sessions_,limits.roles), search_(sessions_,limits.search.tokens), search_router_(search_), result_router_(search_), transfers_(sessions_,limits.transfers,this), connection_router_(transfers_), status_router_(sessions_), chat_(sessions_), message_router_(chat_,limits.chat), hub_messages_(sessions_),
    welcome_message_(default_welcome(limits.welcome_text) ? SharedHubMessageFrame{} : welcome_packet(limits.welcome_text)),
    role_welcome_messages_(role_welcome_packets(limits.hub_profile.role_welcomes)), motd_message_(welcome_packet(limits.motd_text)),
    plain_motd_message_(plain_notice_packet(motd_message_)), topic_message_(topic_packet(limits.hub_profile)),
    user_list_(sessions_), user_login_(sessions_), inf_updates_(sessions_), user_disconnect_(sessions_) {
    security::validate(limits.roles);
    search::validate_security(limits.search);
    transfers::validate_limits(limits.transfers.flood);
    if (limits.anti_flood) { chat::validate(*limits.anti_flood); }
    if (limits.connections == 0 || limits.connections > 65535 ||
        !valid_client_output_bytes(limits.output_per_client) ||
        limits.output_total < limits.output_per_client || limits.output_total > 256 * 1024 * 1024) {
        throw std::invalid_argument("Invalid login/output limits");
    }
    if (limits.hub_profile.user_capacity) { sessions_.set_user_capacity(*limits.hub_profile.user_capacity); }
}
LoginHub::~LoginHub() = default;

users::CapacityStatus LoginHub::capacity_status(users::TimePoint now, const security::PeerLimiter& limiter,
                                                bool tls_listener) noexcept {
    users::CapacityNegotiation negotiation{{limiter.pending_login_limit(), limiter.pending_logins()}, {}};
    if (tls_listener) {
        negotiation.tls_handshakes = users::CapacityUsage::Slots{limiter.tls_handshake_limit(), limiter.tls_handshakes()};
    }
    return {sessions_.capacity_usage(), capacity_denials_.sample(now), sessions_.capacity_pressure(now),
        {limits_.output_per_client, limits_.output_total, queued_}, limits_.hub_profile.user_limit_revision, negotiation};
}

} // namespace dc24h::adc
