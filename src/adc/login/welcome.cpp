#include "output.hpp"
#include "welcome.hpp"

namespace dc24h::adc {
using namespace login_detail;
using admin::HubCommand;
using logging::JsonCategory;

namespace login_detail {
namespace {
struct NoticeBox {
    std::string_view top_left, top_right, bottom_left, bottom_right, horizontal, vertical;
};
constexpr std::array notice_boxes{
    NoticeBox{"+", "+", "+", "+", "-", "|"},
    NoticeBox{"┌", "┐", "└", "┘", "─", "│"},
};

std::string_view trim_spaces(std::string_view value) noexcept {
    const auto first = value.find_first_not_of(' ');
    if (first == value.npos) { return {}; }
    return value.substr(first, value.find_last_not_of(' ') - first + 1);
}

std::string_view take_line(std::string_view& input) noexcept {
    const auto end = input.find('\n');
    const auto line = input.substr(0, end);
    input.remove_prefix(end == input.npos ? input.size() : end + 1);
    return line;
}

std::size_t border_width(std::string_view line, std::string_view left, std::string_view right,
                         std::string_view horizontal) noexcept {
    if (!line.starts_with(left) || !line.ends_with(right) || line.size() < left.size() + right.size()) { return 0; }
    line.remove_prefix(left.size());
    line.remove_suffix(right.size());
    const auto width = line.size() / horizontal.size();
    if (width < 3) { return 0; }
    while (line.starts_with(horizontal)) { line.remove_prefix(horizontal.size()); }
    return line.empty() ? width : 0;
}
}

std::optional<std::string> plain_notice_text(std::string_view text) {
    if (text.find("+---") == text.npos && text.find("┌───") == text.npos) { return {}; }
    std::string plain;
    plain.reserve(text.size());
    bool changed = false;
    while (!text.empty()) {
        const auto line_start = text;
        const auto line = trim_spaces(take_line(text));
        bool unboxed = false;
        for (const auto& box : notice_boxes) {
            const auto width = border_width(line, box.top_left, box.top_right, box.horizontal);
            if (width == 0) { continue; }
            auto rest = text;
            std::string body;
            bool has_content = false;
            while (!rest.empty()) {
                const auto row_start = rest;
                auto row = trim_spaces(take_line(rest));
                if (!row.starts_with(box.vertical) || !row.ends_with(box.vertical) || row.size() < 2 * box.vertical.size()) {
                    if (has_content && border_width(row, box.bottom_left, box.bottom_right, box.horizontal) == width) {
                        if (!row_start.substr(0, row_start.size() - rest.size()).ends_with('\n')) { body.pop_back(); }
                        plain += body;
                        text = rest;
                        changed = unboxed = true;
                    }
                    break;
                }
                row.remove_prefix(box.vertical.size());
                row.remove_suffix(box.vertical.size());
                row = trim_spaces(row);
                has_content |= !row.empty();
                body.append(row).push_back('\n');
            }
            break;
        }
        if (!unboxed) { plain += line_start.substr(0, line_start.size() - text.size()); }
    }
    if (!changed) { return {}; }
    return plain;
}

SharedHubMessageFrame plain_notice_packet(const SharedHubMessageFrame& original) {
    if (original) {
        if (const auto plain = plain_notice_text(original->message().parameters.front())) {
            auto prepared = make_hub_message(*plain);
            if (auto* frame = std::get_if<SharedHubMessageFrame>(&prepared)) { return std::move(*frame); }
        }
    }
    return original;
}

SharedHubMessageFrame welcome_packet(const std::optional<std::string>& text) {
    if (!text) { return {}; }
    chat::validate_welcome(*text);
    auto prepared = make_hub_message(*text);
    if (auto* frame = std::get_if<SharedHubMessageFrame>(&prepared)) { return std::move(*frame); }
    throw std::invalid_argument("Invalid chat welcome message");
}

std::array<SharedHubMessageFrame, accounts::role_catalog.size()> role_welcome_packets(const hub::RoleWelcomes& welcomes) {
    std::array<SharedHubMessageFrame, accounts::role_catalog.size()> frames{};
    if (!hub::valid_role_welcomes(welcomes)) { throw std::invalid_argument("Invalid role welcome message"); }
    for (std::size_t index = 0; index < welcomes.size(); ++index) {
        frames[index] = welcome_packet(welcomes[index]);
    }
    return frames;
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

SharedHubMessageFrame prepare_notice(std::string_view text) {
    if (text.size() > chat::max_welcome_bytes) { return {}; }
    auto prepared = make_hub_message(text);
    if (auto* frame = std::get_if<SharedHubMessageFrame>(&prepared)) { return std::move(*frame); }
    return {};
}

static std::string render_greeting(std::string_view greeting, std::string_view nickname, std::string_view hub_name) {
    std::string personalized;
    while (!greeting.empty()) {
        if (greeting.starts_with("<user-login>")) {
            personalized += nickname;
            greeting.remove_prefix(std::string_view("<user-login>").size());
        } else if (greeting.starts_with("<hub-name>")) {
            personalized += hub_name;
            greeting.remove_prefix(std::string_view("<hub-name>").size());
        } else {
            personalized += greeting.front();
            greeting.remove_prefix(1);
        }
    }
    return personalized;
}

SharedHubMessageFrame default_greeting(std::string_view nickname, const hub::Profile& profile) {
    const auto greeting = profile.message(chat::default_welcome_message);
    auto frame = prepare_notice(render_greeting(greeting, nickname, profile.name));
    // Interpolation can break NFC at a boundary between otherwise valid strings.
    if (!frame && greeting != chat::default_welcome_message) {
        frame = prepare_notice(render_greeting(chat::default_welcome_message, nickname, profile.name));
    }
    return frame;
}

std::array<SharedHubMessageFrame, 4> welcome_summary(const hub::Profile& profile,
        std::chrono::seconds elapsed, std::size_t online_users, long double shared_bytes) {
    // GCC 11 can leak earlier frames when a later initializer throws. Assign
    // into an already constructed array so every frame is cleaned up.
    std::array<SharedHubMessageFrame, 4> summary{};
    summary[0] = prepare_notice(message_field(profile, "Software", "dc24h.eu " + std::string(dc24h::version)));
    summary[1] = prepare_notice(message_field(profile, "Uptime", format_uptime(elapsed, profile)));
    summary[2] = prepare_notice(message_field(profile, "Users", std::to_string(online_users)));
    summary[3] = prepare_notice(message_field(profile, "Share", format_share(shared_bytes)));
    return summary;
}
} // namespace login_detail

void LoginHub::complete_login(Peer& peer) {
    std::shared_ptr<const PreparedFrame> published;
    const auto previous_frames = peer.output.size();
    const auto rollback = [&] {
        while (peer.output.size() > previous_frames) { peer.output.pop_back(); }
    };
    try {
        if (limits_.bans) {
            const auto now = bans::Directory::now();
            const auto account = peer.lifecycle.transport() == users::Transport::adcs && peer.verified_account ?
                std::optional{peer.verified_account->value()} : std::nullopt;
            if (const auto ban = limits_.bans->ip_for_account(peer.peer_address, account, now)) {
                reject(peer,ban->expires_at ? "232" : "231",{},"Access blocked",users::CloseCause::banned,
                    users::Clock::now(),ban->expires_at ? *ban->expires_at-now : -1);
                return;
            }
        }
        const auto& info = *peer.session.info();
        const auto nickname = *info.field("NI");
        if (bot_nickname_reserved(nickname)) { reject(peer, "222"); return; }
        // Another client can take the last hub slot while PAS is pending.
        const auto role = info.authenticated_role();
        if (const auto full = sessions_.user_capacity_error(role)) {
            (void)reject_user_capacity(peer, *full, role);
            return;
        }
        const auto share = limits_.hub_profile.share_limits.effective(role);
        if (const auto violation = share.violation(info.integer("SS").value_or(0))) {
            reject(peer, "225", "BINF", share_denial(share, *violation));
            return;
        }
        // A concurrent login can reserve these keys while PAS is pending.
        // Check before queueing welcome output, since rejection preserves its front.
        if (sessions_.by_cid(*info.field("ID"))) { reject(peer, "224"); return; }
        if (sessions_.by_nickname(nickname)) { reject(peer, "222"); return; }
        const auto budget = std::min(limits_.output_per_client - peer.queued, limits_.output_total - queued_);
        const auto welcome_index = security::role_rank(role);
        auto greeting = limits_.welcome_text && welcome_index ? role_welcome_messages_[*welcome_index] : SharedHubMessageFrame{};
        const bool include_summary = !greeting && default_welcome(limits_.welcome_text);
        if (!greeting) {
            greeting = include_summary ? default_greeting(nickname, limits_.hub_profile) : welcome_message_;
        }
        const auto greeting_bytes = greeting ? greeting->wire().size() : 0;
        if (greeting_bytes > budget) {
            note_capacity_denial(users::CapacityDenialTracker::Gate::welcome_output, users::Clock::now());
            force_close_for_output(peer, users::CloseCause::output_limit);
            return;
        }
        auto result = user_list_.prepare(peer.lifecycle.id(), peer.session, [this](users::SessionId id) -> UserList::MemberInfo {
            const auto found = peers_.find(id.value());
            if (found == peers_.end() || !found->second->session.info()) { return {}; }
            return {&*found->second->session.info(), &found->second->public_inf};
        }, budget - greeting_bytes, limits_.hub_profile,
           !peer.hub_info_sent || !limits_.hub_profile.failover_addresses.wire_value().empty(),
           bot_ ? std::optional(bot_->information()) : std::nullopt);
        if (const auto* error = std::get_if<UserListError>(&result)) {
            const auto now = users::Clock::now();
            if (*error == UserListError::output_limit) {
                note_capacity_denial(users::CapacityDenialTracker::Gate::welcome_output, now);
                check_model(sessions_.force_close(peer.lifecycle.id(), users::CloseCause::output_limit, now));
            } else {
                check_model(sessions_.force_close(peer.lifecycle.id(), users::CloseCause::internal_error, now));
            }
            return;
        }
        auto& plan = std::get<InitialUserList>(result);
        const auto bytes = plan.wire_bytes() + greeting_bytes;
        Peer::WelcomeNotices notices{
            .online_users = plan.online_users(),
            .shared_bytes = plan.shared_bytes(),
            .summary = include_summary,
        };
        notices.notices[4] = motd_message_;
        notices.notices[Peer::WelcomeNotices::topic_index] = topic_message_;
        auto frames = std::move(plan).release();
        published = std::move(frames.back());
        frames.pop_back();
        // Stage the preflighted batch on the reactor thread. Charge and expose
        // it to the transport only after registration succeeds.
        UserLoginResult error;
        try {
            for (auto& frame : frames) {
                peer.output.push_back({std::move(frame), Completion::observe});
            }
            peer.output.push_back({published, Completion::own_inf});
            if (greeting) { peer.output.push_back({std::move(greeting), Completion::welcome_notice}); }
            const auto now = users::Clock::now();
            error = peer.verified_account ? user_login_.register_approved(peer.lifecycle.id(), peer.session, now)
                                          : user_login_.register_guest(peer.lifecycle.id(), peer.session, now);
        } catch (const std::bad_alloc&) {
            rollback();
            throw;
        }
        if (error) {
            rollback();
            if (const auto* failure = std::get_if<users::RegistryError>(&*error);
                failure && reject_user_capacity(peer, *failure, role)) { return; }
            reject(peer, user_login_status(*error));
            return;
        }
        peer.public_inf = published;
        peer.welcome_notices.emplace(std::move(notices));
        peer.queued += bytes;
        queued_ += bytes;
        peer.publication = ++last_publication_;
    } catch (const std::bad_alloc&) {
        check_model(sessions_.force_close(peer.lifecycle.id(), users::CloseCause::internal_error, users::Clock::now()));
        return;
    }
    if (previous_frames == 0 && transport_changed_) { transport_changed_(peer.lifecycle.id()); }
    relay(peer, published, false);
}

void LoginHub::queue_welcome_notice(Peer& peer) {
    if (!peer.welcome_notices) { return; }
    auto& welcome = *peer.welcome_notices;
    try {
        if (welcome.summary) {
            auto summary = welcome_summary(limits_.hub_profile,
                std::chrono::duration_cast<std::chrono::seconds>(users::Clock::now() - started_at_),
                welcome.online_users, welcome.shared_bytes);
            std::ranges::move(summary, welcome.notices.begin());
            welcome.summary = false;
        }
        while (welcome.next_notice < welcome.notices.size()) {
            const auto index = welcome.next_notice++;
            auto notice = std::move(welcome.notices[index]);
            if (notice && notice->wire().size() <= limits_.output_per_client - peer.queued &&
                          notice->wire().size() <= limits_.output_total - queued_) {
                // A deferred live topic follows any previously queued edits.
                const bool front = index != Peer::WelcomeNotices::topic_index || !welcome.defer_topic;
                (void)enqueue_frame(peer, {std::move(notice), Completion::welcome_notice}, OutputPolicy::ordinary, front);
                return;
            }
        }
    } catch (const std::bad_alloc&) {}
    peer.welcome_notices.reset();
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
        if (auto reply = bot_->private_message(peer.session.sid(), notice); reply && reply->wire.size() <= available) {
            (void)enqueue_prepared(peer, std::move(reply->message), std::move(reply->wire), Completion::observe);
        }
    } else {
        const auto prepared = make_hub_message(notice);
        if (const auto* frame = std::get_if<SharedHubMessageFrame>(&prepared); frame && (*frame)->wire().size() <= available) {
            (void)enqueue_shared(peer, *frame);
        }
    }
}


} // namespace dc24h::adc
