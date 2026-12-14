#include "output.hpp"
#include "welcome.hpp"

namespace dc24h::adc {
using namespace login_detail;
using admin::HubCommand;
using logging::JsonCategory;

namespace login_detail {
SharedHubMessageFrame welcome_packet(const std::optional<std::string>& text) {
    if (!text) { return {}; }
    chat::validate_welcome(*text);
    auto prepared = make_hub_message(*text);
    if (auto* frame = std::get_if<SharedHubMessageFrame>(&prepared)) { return std::move(*frame); }
    throw std::invalid_argument("Invalid chat welcome message");
}
std::string message_field(const hub::Profile& profile, std::string_view label, std::string_view value) {
    return std::string(profile.message(label)).append(": ").append(value);
}

SharedHubMessageFrame topic_packet(const hub::Profile& profile) {
    return profile.topic.empty() ? SharedHubMessageFrame{} : welcome_packet(message_field(profile, "Topic", profile.topic));
}

std::string format_uptime(std::chrono::seconds elapsed, const hub::Profile& profile) {
    using namespace std::chrono;
    struct Unit { seconds length; std::string_view singular, plural; };
    constexpr std::array units{
        Unit{days(365), "year", "years"}, Unit{days(7), "week", "weeks"}, Unit{days(1), "day", "days"},
        Unit{hours(1), "hour", "hours"}, Unit{minutes(1), "minute", "minutes"}, Unit{seconds(1), "second", "seconds"},
    };
    std::string result;
    for (const auto& [length, singular, plural] : units) {
        const auto count = elapsed / length;
        if (count == 0) { continue; }
        elapsed %= length;
        if (!result.empty()) { result += ' '; }
        result.append(std::to_string(count)).append(" ").append(profile.message(count == 1 ? singular : plural));
    }
    return result.empty() ? std::string("0 ").append(profile.message("seconds")) : result;
}

std::string format_share(long double bytes) {
    constexpr std::array units{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "ZiB", "YiB"};
    std::size_t unit = 0;
    while (bytes >= 1024 && unit + 1 < units.size()) {
        bytes /= 1024;
        ++unit;
    }
    std::ostringstream result;
    result.imbue(std::locale::classic());
    result << std::fixed << std::setprecision(unit == 0 ? 0 : 2) << bytes << ' ' << units[unit];
    return result.str();
}

bool default_welcome(const std::optional<std::string>& welcome) noexcept {
    return welcome && *welcome == chat::default_welcome_message;
}

std::array<SharedHubMessageFrame, 5> welcome_summary(std::string_view nickname, const hub::Profile& profile,
        std::chrono::seconds elapsed, const InitialUserList& users) {
    auto greeting = profile.message(chat::default_welcome_message);
    std::string personalized;
    while (!greeting.empty()) {
        if (greeting.starts_with("<user-login>")) {
            personalized += nickname;
            greeting.remove_prefix(std::string_view("<user-login>").size());
        } else if (greeting.starts_with("<hub-name>")) {
            personalized += profile.name;
            greeting.remove_prefix(std::string_view("<hub-name>").size());
        } else {
            personalized += greeting.front();
            greeting.remove_prefix(1);
        }
    }
    // GCC 11 can leak earlier frames when a later initializer throws. Assign
    // into an already constructed array so every frame is cleaned up.
    std::array<SharedHubMessageFrame, 5> summary{};
    summary[0] = welcome_packet(std::move(personalized));
    summary[1] = welcome_packet(message_field(profile, "Software", "dc24h.eu " + std::string(dc24h::version)));
    summary[2] = welcome_packet(message_field(profile, "Uptime", format_uptime(elapsed, profile)));
    summary[3] = welcome_packet(message_field(profile, "Users", std::to_string(users.online_users())));
    summary[4] = welcome_packet(message_field(profile, "Share", format_share(users.shared_bytes())));
    return summary;
}
} // namespace login_detail

void LoginHub::complete_login(Peer& peer) {
    std::optional<Message> published;
    try {
        if (bot_nickname_reserved(*peer.session.info()->field("NI"))) { reject(peer, "222"); return; }
        // Another client can take the last hub slot while PAS is pending.
        if (sessions_.users_full()) { reject(peer, "211", {}, "Hub user limit reached"); return; }
        if (sessions_.role_full(peer.session.info()->authenticated_role())) {
            reject(peer, "211", {}, "Hub user limit for this role reached");
            return;
        }
        const auto& info = *peer.session.info();
        const auto share = limits_.hub_profile.share_limits.effective(info.authenticated_role());
        if (const auto violation = share.violation(info.integer("SS").value_or(0))) {
            reject(peer, "225", "BINF", share_denial(share, *violation));
            return;
        }
        const auto available = std::min(limits_.output_per_client - peer.queued, limits_.output_total - queued_);
        const auto fixed_bytes = (welcome_message_ ? welcome_message_->wire().size() : 0) +
            (motd_message_ ? motd_message_->wire().size() : 0) +
            (topic_message_ ? topic_message_->wire().size() : 0);
        if (fixed_bytes > available) {
            check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::output_limit,users::Clock::now()));
            return;
        }
        auto result = user_list_.prepare(peer.lifecycle.id(), peer.session,
            [this](users::SessionId owner) -> const ClientInfo* {
                const auto found = peers_.find(owner.value());
                return found != peers_.end() && found->second->session.info() ? &*found->second->session.info() : nullptr;
            }, available - fixed_bytes, limits_.hub_profile, !peer.hub_info_sent,
            bot_ ? std::optional{bot_->information()} : std::nullopt);
        if (const auto* error = std::get_if<UserListError>(&result)) {
            const auto cause = *error == UserListError::output_limit ? users::CloseCause::output_limit : users::CloseCause::internal_error;
            check_model(sessions_.force_close(peer.lifecycle.id(),cause,users::Clock::now()));
            return;
        }
        auto& user_list = std::get<InitialUserList>(result);
        std::array<SharedHubMessageFrame, 5> summary{};
        if (default_welcome(limits_.welcome_text)) {
            // UserList has verified the nickname and collected only ready users' shares.
            summary = welcome_summary(*peer.session.info()->field("NI"), limits_.hub_profile,
                std::chrono::duration_cast<std::chrono::seconds>(users::Clock::now() - started_at_), user_list);
            auto remaining = available - fixed_bytes - user_list.wire_bytes();
            for (const auto& frame : summary) {
                if (frame->wire().size() > remaining) {
                    check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::output_limit,users::Clock::now()));
                    return;
                }
                remaining -= frame->wire().size();
            }
        }
        auto prepared = std::move(user_list).release();
        published = prepared.back().message;
        for (std::size_t i = 0; i < prepared.size(); ++i) {
            if (!enqueue_prepared(peer, prepared[i].message, std::move(prepared[i].wire),
                    i + 1 == prepared.size() ? Completion::welcome : Completion::observe)) { return; }
        }
        // Client sees its own INF before system chat. Queue before the
        // registry commit/publication; readiness still ends at own INF.
        for (const auto& frame : summary) {
            if (frame && !enqueue_shared(peer, frame)) { return; }
        }
        if (welcome_message_ && !enqueue_shared(peer, welcome_message_)) { return; }
        if (motd_message_ && !enqueue_shared(peer, motd_message_)) { return; }
        if (topic_message_ && !enqueue_shared(peer, topic_message_)) { return; }
        if (const auto error = user_login_.register_approved(peer.lifecycle.id(), peer.session, users::Clock::now())) {
            reject(peer, user_login_status(*error)); return;
        }
    } catch (const std::bad_alloc&) {
        // Welcome planning/queueing and registration failures publish no
        // user. Preserve pinned output until immediate transport cleanup.
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
        return;
    }
    // Publication follows the complete prepared welcome and registry
    // commit. Subsequent FIFO joins/updates/quits follow own INF.
    relay(peer.lifecycle.id().value(), *published);
}

void LoginHub::send_user_info(Peer& peer) {
    const auto& user = *peer.lifecycle.user();
    const auto& profile = user.profile();
    const auto& features = profile.data().features;
    const auto advertises = [&](std::string_view feature) { return std::ranges::find(features, feature) != features.end(); };
    const bool client_tls = transfers::advertised_protocols(profile).adcs || advertises("ADC0");
    const bool client_nat = advertises("NATT") || advertises("NAT0");
    auto version = std::string_view(peer.tls_version);
    if (version.starts_with("TLSv")) { version.remove_prefix(4); }
    const auto location = limits_.locate_user ? limits_.locate_user(peer.numeric_address) : UserLocation{};
    const auto& hub_profile = limits_.hub_profile;
    const auto t = [&](std::string_view text) { return hub_profile.message(text); };
    const auto or_unknown = [&](const std::string& value) -> std::string_view {
        return value.empty() ? t("No data") : value;
    };
    std::string notice(t("Your connection details"));
    notice.append(":\n");
    const auto add = [&](std::string_view label, std::string_view value) {
        notice.append("\n[~] ").append(message_field(hub_profile, label, value));
    };
    add("Username", user.identity().nickname());
    add("IP", peer.numeric_address);
    add("Country", or_unknown(location.country));
    add("City", or_unknown(location.city));
    add("Hub TLS", version.empty() ? t("No") : version);
    add("Client TLS", t(client_tls ? "Yes" : "No"));
    add("Client NAT", t(client_nat ? "Yes" : "No"));

    const auto available = std::min(limits_.output_per_client - peer.queued, limits_.output_total - queued_);
    if (bot_) {
        auto message = bot_->private_message(peer.session.sid(), std::move(notice));
        auto encoded = serialize_msg(message);
        if (auto* wire = std::get_if<std::string>(&encoded); wire && wire->size() <= available) {
            (void)enqueue_prepared(peer, message, std::move(*wire), Completion::observe);
        }
    } else {
        const auto prepared = make_hub_message(notice);
        if (const auto* frame = std::get_if<SharedHubMessageFrame>(&prepared); frame && (*frame)->wire().size() <= available) {
            (void)enqueue_shared(peer, *frame);
        }
    }
}


} // namespace dc24h::adc
