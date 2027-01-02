#include "output.hpp"
#include "welcome.hpp"

namespace dc24h::adc {
using namespace login_detail;
using admin::HubCommand;
using logging::JsonCategory;

void LoginHub::update_hub_profile(const hub::Profile& profile) {
    const auto& previous = limits_.hub_profile;
    if (profile == previous) { return; }
    const bool changed_failover = profile.failover_addresses != previous.failover_addresses;
    const bool changed_info = profile.name != previous.name || profile.description != previous.description || changed_failover;
    const bool changed_topic = profile.topic != previous.topic;
    auto info = changed_info ? std::optional(hub_information(profile)) : std::nullopt;
    if (changed_failover && profile.failover_addresses.wire_value().empty()) { info->parameters.emplace_back("FO"); }
    const auto frame = info && peers_.size() > 1 ? prepare_presence_frame(*info) : nullptr;
    auto next_topic = changed_topic || profile.message("Topic") != previous.message("Topic") ? topic_packet(profile) : topic_message_;
    const auto announcement = changed_topic && !next_topic ? welcome_packet(std::string(profile.message("Topic cleared."))) : next_topic;
    auto next_welcomes = profile.role_welcomes != previous.role_welcomes ? role_welcome_packets(profile.role_welcomes) : role_welcome_messages_;
    auto updated = profile;
    if (profile.user_capacity != previous.user_capacity) {
        sessions_.set_user_capacity(profile.user_capacity.value_or(users::UserCapacity(limits_.users)));
    }
    limits_.hub_profile = std::move(updated);
    topic_message_ = std::move(next_topic);
    role_welcome_messages_ = std::move(next_welcomes);
    if (!changed_info && !changed_topic) { return; }
    for (const auto& [id, peer] : peers_) {
        (void)id;
        if (!public_member(peer->lifecycle)) {
            // A negotiating peer may already have received the early ADPING information.
            if (changed_info) { peer->hub_info_sent = false; }
            continue;
        }
        try {
            if (info && !enqueue_presence(*peer, *info, frame)) { continue; }
            if (changed_topic) {
                const bool announced = enqueue_shared(*peer, announcement);
                if (auto& welcome = peer->welcome_notices;
                    welcome && welcome->next_notice <= Peer::WelcomeNotices::topic_index) {
                    welcome->notices[Peer::WelcomeNotices::topic_index] = announced ? nullptr : announcement;
                    welcome->defer_topic = !announced;
                }
            }
        }
        catch (const std::bad_alloc&) {
            check_model(sessions_.force_close(peer->lifecycle.id(), users::CloseCause::internal_error, users::Clock::now()));
        }
    }
    if (changed_topic) { run_message_actions(hub::on_topic_change, nullptr, {}, users::Clock::now()); }
}

void LoginHub::update_hublist(std::shared_ptr<const hublist::Settings> settings) noexcept {
    limits_.hublist = std::move(settings);
}

hublist::Statistics LoginHub::hublist_statistics(users::TimePoint now) const noexcept {
    constexpr auto max_integer = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
    const auto share = sessions_.ready_share_totals();
    const auto elapsed = std::max(now, started_at_) - started_at_;
    const auto uptime = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(elapsed).count());
    return {sessions_.counts().ready, std::min(share.bytes, max_integer), std::min(share.files, max_integer),
            sessions_.user_capacity(), uptime};
}

void LoginHub::relay(Peer& source, const std::shared_ptr<const PreparedFrame>& frame, bool include_source) {
    const auto subject = source.lifecycle.id().value();
    for (auto& [id, peer] : peers_) {
        if ((id != subject || include_source) && public_member(peer->lifecycle)) {
            try { (void)enqueue_frame(*peer, {frame, Completion::observe}, OutputPolicy::presence); }
            catch (const std::bad_alloc&) {
                check_model(sessions_.force_close(peer->lifecycle.id(), users::CloseCause::internal_error, users::Clock::now()));
            }
        }
    }
}


} // namespace dc24h::adc
