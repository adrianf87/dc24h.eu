#include "output.hpp"
#include "welcome.hpp"

#include <iterator>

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
        std::chrono::seconds elapsed, std::size_t online_users, long double shared_bytes) {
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
    // Interpolation can break NFC at a boundary between otherwise valid strings.
    const auto prepare_notice = [](std::string_view text) -> SharedHubMessageFrame {
        if (text.size() > chat::max_welcome_bytes) { return {}; }
        auto prepared = make_hub_message(text);
        if (auto* frame = std::get_if<SharedHubMessageFrame>(&prepared)) { return std::move(*frame); }
        return {};
    };
    // GCC 11 can leak earlier frames when a later initializer throws. Assign
    // into an already constructed array so every frame is cleaned up.
    std::array<SharedHubMessageFrame, 5> summary{};
    summary[0] = prepare_notice(personalized);
    summary[1] = prepare_notice(message_field(profile, "Software", "dc24h.eu " + std::string(dc24h::version)));
    summary[2] = prepare_notice(message_field(profile, "Uptime", format_uptime(elapsed, profile)));
    summary[3] = prepare_notice(message_field(profile, "Users", std::to_string(online_users)));
    summary[4] = prepare_notice(message_field(profile, "Share", format_share(shared_bytes)));
    return summary;
}
} // namespace login_detail

void LoginHub::complete_login(Peer& peer) {
    std::optional<Message> published;
    try {
        const auto& info = *peer.session.info();
        const auto nickname = *info.field("NI");
        if (bot_nickname_reserved(nickname)) { reject(peer, "222"); return; }
        // Another client can take the last hub slot while PAS is pending.
        if (sessions_.users_full()) { reject(peer, "211", {}, "Hub user limit reached"); return; }
        if (sessions_.role_full(info.authenticated_role())) {
            reject(peer, "211", {}, "Hub user limit for this role reached");
            return;
        }
        const auto share = limits_.hub_profile.share_limits.effective(info.authenticated_role());
        if (const auto violation = share.violation(info.integer("SS").value_or(0))) {
            reject(peer, "225", "BINF", share_denial(share, *violation));
            return;
        }
        // A concurrent login can reserve these keys while PAS is pending.
        // Check before queueing welcome output, since rejection preserves its front.
        if (sessions_.by_cid(*info.field("ID"))) { reject(peer, "224"); return; }
        if (sessions_.by_nickname(nickname)) { reject(peer, "222"); return; }
        published = info.public_message(*Sid::parse(peer.session.sid()));
        const auto own = serialize(*published);
        const auto* wire = std::get_if<std::string>(&own);
        if (!wire || wire->size() > limits_.output_per_client) {
            check_model(sessions_.force_close(peer.lifecycle.id(), users::CloseCause::output_limit, users::Clock::now()));
            return;
        }
        auto& welcome = peer.welcome.emplace(Peer::Welcome{
            .cutoff = last_publication_,
            .shared_bytes = static_cast<long double>(info.integer("SS").value_or(0)),
            .summary = default_welcome(limits_.welcome_text),
        });
        welcome.notices[5] = welcome_message_;
        welcome.notices[6] = motd_message_;
        welcome.notices[7] = topic_message_;
        if (!queue_welcome(peer, false)) { return; }
        const auto now = users::Clock::now();
        const auto error = peer.verified_account ? user_login_.register_approved(peer.lifecycle.id(), peer.session, now)
                                                 : user_login_.register_guest(peer.lifecycle.id(), peer.session, now);
        if (error) { reject(peer, user_login_status(*error)); return; }
        peer.publication = ++last_publication_;
    } catch (const std::bad_alloc&) {
        // Welcome planning/queueing and registration failures publish no
        // user. Preserve pinned output until immediate transport cleanup.
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
        return;
    }
    relay(peer, *published, false);
}

bool LoginHub::queue_welcome(Peer& peer, bool front) {
    using Stage = Peer::Welcome::Stage;
    auto& welcome = *peer.welcome;
    const auto emit = [&](Message message, Completion completion = Completion::welcome) {
        auto encoded = serialize(message);
        if (auto* wire = std::get_if<std::string>(&encoded)) {
            return enqueue_frame(peer, {OutputFrame::Owned{std::move(message), std::move(*wire)}, completion},
                OutputPolicy::required, front);
        }
        check_model(sessions_.force_close(peer.lifecycle.id(), users::CloseCause::internal_error, users::Clock::now()));
        return false;
    };
    try {
        if (front && welcome.stage <= Stage::bot && std::exchange(welcome.nickname_released, false)) {
            // The previous write is complete. Deliver queued roster changes in
            // order before a live entry can show a nickname they release.
            const auto end = std::stable_partition(peer.output.begin(), peer.output.end(), [](const OutputFrame& frame) {
                const auto& message = frame.message();
                return (message.kind == Command::inf && message.type == MessageType::broadcast) || message.kind == Command::qui;
            });
            if (end != peer.output.begin()) {
                std::prev(end)->completion = Completion::welcome;
                return true;
            }
        }
        if (welcome.stage == Stage::hub) {
            welcome.stage = Stage::roster;
            if (!peer.hub_info_sent) { return emit(hub_information(limits_.hub_profile)); }
        }
        if (welcome.stage == Stage::roster) {
            while (const auto* member = sessions_.next_public_user(welcome.cursor)) {
                welcome.cursor = member->id().value();
                const auto& existing = *peers_.at(welcome.cursor);
                if (existing.publication > welcome.cutoff) { continue; }
                if (const auto& info = existing.session.info()) {
                    if (auto message = UserList::public_inf(*member, *info)) {
                        if (member->ready()) {
                            ++welcome.online_users;
                            welcome.shared_bytes += static_cast<long double>(info->integer("SS").value_or(0));
                        }
                        return emit(std::move(*message));
                    }
                }
                check_model(sessions_.force_close(peer.lifecycle.id(), users::CloseCause::internal_error, users::Clock::now()));
                return false;
            }
            welcome.stage = Stage::bot;
        }
        if (welcome.stage == Stage::bot) {
            welcome.stage = Stage::own;
            if (bot_) { return emit(bot_->information()); }
        }
        if (welcome.stage == Stage::own) {
            welcome.stage = Stage::notices;
            return emit(peer.session.info()->public_message(*Sid::parse(peer.session.sid())), Completion::own_inf);
        }
        if (welcome.summary) {
            auto summary = welcome_summary(*peer.session.info()->field("NI"), limits_.hub_profile,
                std::chrono::duration_cast<std::chrono::seconds>(users::Clock::now() - started_at_),
                welcome.online_users, welcome.shared_bytes);
            std::ranges::move(summary, welcome.notices.begin());
            welcome.summary = false;
        }
        while (welcome.next_notice < welcome.notices.size()) {
            auto notice = std::move(welcome.notices[welcome.next_notice++]);
            if (notice && notice->wire().size() <= limits_.output_per_client - peer.queued &&
                          notice->wire().size() <= limits_.output_total - queued_) {
                return enqueue_frame(peer, {std::move(notice), Completion::welcome}, OutputPolicy::ordinary, front);
            }
        }
        peer.welcome.reset();
        return true;
    } catch (const std::bad_alloc&) {
        peer.welcome.reset();
        if (peer.lifecycle.ready()) { return true; }
        check_model(sessions_.force_close(peer.lifecycle.id(), users::CloseCause::internal_error, users::Clock::now()));
        return false;
    }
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
            (void)enqueue_prepared(peer, std::move(message), std::move(*wire), Completion::observe);
        }
    } else {
        const auto prepared = make_hub_message(notice);
        if (const auto* frame = std::get_if<SharedHubMessageFrame>(&prepared); frame && (*frame)->wire().size() <= available) {
            (void)enqueue_shared(peer, *frame);
        }
    }
}


} // namespace dc24h::adc
