#include "output.hpp"
#include "welcome.hpp"

namespace dc24h::adc {
using namespace login_detail;
using admin::HubCommand;
using logging::JsonCategory;

void LoginHub::update_hub_profile(const hub::Profile& profile) {
    const auto& previous = limits_.hub_profile;
    if (profile == previous) { return; }
    const bool changed_info = profile.name != previous.name || profile.description != previous.description;
    const bool changed_topic = profile.topic != previous.topic;
    const auto info = changed_info ? std::optional(hub_information(profile)) : std::nullopt;
    auto next_topic = changed_topic || profile.message("Topic") != previous.message("Topic") ? topic_packet(profile) : topic_message_;
    const auto announcement = changed_topic && !next_topic ? welcome_packet(std::string(profile.message("Topic cleared."))) : next_topic;
    auto updated = profile;
    if (profile.user_capacity != previous.user_capacity) {
        sessions_.set_user_capacity(profile.user_capacity.value_or(users::UserCapacity(limits_.users)));
    }
    limits_.hub_profile = std::move(updated);
    topic_message_ = std::move(next_topic);
    if (!changed_info && !changed_topic) { return; }
    for (const auto& [id, peer] : peers_) {
        (void)id;
        if (!public_member(peer->lifecycle)) { continue; }
        try {
            if (info && !enqueue(*peer, *info, Completion::observe, OutputPolicy::presence)) { continue; }
            if (changed_topic) { (void)enqueue_shared(*peer, announcement); }
        }
        catch (const std::bad_alloc&) {
            check_model(sessions_.force_close(peer->lifecycle.id(), users::CloseCause::internal_error, users::Clock::now()));
        }
    }
}

void LoginHub::update_hublist(std::shared_ptr<const hublist::Settings> settings) noexcept {
    limits_.hublist = std::move(settings);
    next_hublist_sample_ = {};
}

hublist::Statistics LoginHub::hublist_statistics(users::TimePoint now) noexcept {
    if (now >= next_hublist_sample_) {
        // Pingers and the registrar share one bounded scan per second.
        constexpr auto max_integer = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
        const auto add = [](std::uint64_t& total, std::optional<std::int64_t> declared) {
            total += std::min(max_integer - total, static_cast<std::uint64_t>(declared.value_or(0)));
        };
        hublist_sample_.users = sessions_.statistics().online();
        hublist_sample_.shared_bytes = 0;
        hublist_sample_.shared_files = 0;
        for (const auto& [id, peer] : peers_) {
            (void)id;
            if (!peer->lifecycle.ready() || !peer->session.info()) { continue; }
            add(hublist_sample_.shared_bytes, peer->session.info()->integer("SS"));
            add(hublist_sample_.shared_files, peer->session.info()->integer("SF"));
        }
        next_hublist_sample_ = now + std::chrono::seconds(1);
    }
    auto result = hublist_sample_;
    result.maximum_users = sessions_.user_capacity();
    result.uptime = static_cast<std::uint64_t>(std::max<std::int64_t>(0,
        std::chrono::duration_cast<std::chrono::seconds>(now - started_at_).count()));
    return result;
}

bool LoginHub::needs_presence(const Peer& recipient, Id subject, std::uint64_t publication) const noexcept {
    if (!public_member(recipient.lifecycle)) { return false; }
    if (const auto& welcome = recipient.welcome) {
        // Before the cursor, the snapshot is already queued. Beyond it, a
        // live snapshot will reflect the change or omit the departed member.
        // Later admissions need a queued announcement since the roster skips them.
        return publication > welcome->cutoff || subject <= welcome->cursor ||
            welcome->stage > Peer::Welcome::Stage::roster;
    }
    return true;
}

void LoginHub::relay(Peer& source, const Message& message, bool include_source, Completion completion) {
    const auto subject = source.lifecycle.id().value();
    for (auto& [id, peer] : peers_) {
        if ((id != subject || include_source) && needs_presence(*peer, subject, source.publication)) {
            try { (void)enqueue(*peer, message, completion, OutputPolicy::presence); }
            catch (const std::bad_alloc&) {
                check_model(sessions_.force_close(peer->lifecycle.id(), users::CloseCause::internal_error, users::Clock::now()));
            }
        }
    }
}


} // namespace dc24h::adc
