#include "output.hpp"
#include "welcome.hpp"

#include "dc24h/transfers/capabilities.hpp"

namespace dc24h::adc {
using namespace login_detail;

namespace {

bool allowed(const hub::MessageAction& rule, accounts::Role role) noexcept {
    const auto rank = security::role_rank(role);
    return rank && rank >= security::role_rank(rule.minimum) && rank <= security::role_rank(rule.maximum);
}

bool active(const users::Profile& profile) noexcept {
    const auto capabilities = transfers::client_capabilities(profile);
    return capabilities.tcp4 || capabilities.tcp6;
}

template<class Resolve>
std::string expand(std::string_view input, Resolve resolve) {
    std::string result;
    while (!input.empty()) {
        const auto start = input.find("%[");
        const auto end = start == input.npos ? input.npos : input.find(']', start + 2);
        if (end == input.npos) {
            if (input.size() > hub::max_rendered_message_bytes - result.size()) { return {}; }
            result.append(input);
            break;
        }
        const auto value = resolve(input.substr(start + 2, end - start - 2));
        const auto replacement = value ? std::string_view(*value) : input.substr(start, end - start + 1);
        if (start + replacement.size() > hub::max_rendered_message_bytes - result.size()) { return {}; }
        result.append(input.substr(0, start)).append(replacement);
        input.remove_prefix(end + 1);
    }
    return result;
}

std::string_view tidy_parameters(std::string_view input) {
    const auto start = input.find_first_not_of(' ');
    return start == input.npos ? std::string_view{} : input.substr(start, input.find_last_not_of(' ') - start + 1);
}

std::string two_digits(unsigned value) {
    auto result = std::to_string(value);
    if (result.size() == 1) { result.insert(result.begin(), '0'); }
    return result;
}

} // namespace

const hub::MessageActionSource* LoginHub::find_message_action(const Message& message, bool to_bot) const {
    const auto& actions = limits_.hub_profile.message_actions;
    if (!actions || message.parameters.empty() ||
        (!to_bot && (message.type != MessageType::broadcast || message.parameters.size() != 1))) { return nullptr; }
    const auto text = std::string_view(message.parameters.front());
    if (text.empty() || (text.front() != '+' && text.front() != '!') || text.find('\n') != text.npos) { return nullptr; }
    const auto word = text.substr(0, text.find(' '));
    if (word.size() > 32) { return nullptr; }
    const auto found = actions->find(hub::canonical_message_command(word));
    return found == actions->end() ? nullptr : &found->second;
}

void LoginHub::sync_message_actions(users::TimePoint now) {
    const auto& actions = limits_.hub_profile.message_actions;
    if (actions == live_message_actions_) { return; }
    decltype(message_action_timers_) timers;
    if (actions) {
        for (const auto& [name, source] : *actions) {
            MessageActionTimer timer{now + std::chrono::seconds(source.rule.interval_seconds), {}};
            if (const auto previous = message_action_timers_.find(name); previous != message_action_timers_.end()) {
                const auto& old_rule = live_message_actions_->at(name).rule;
                if (old_rule.interval_seconds == source.rule.interval_seconds) { timer.due = previous->second.due; }
                timer.next_broadcast = previous->second.next_broadcast;
            }
            timers.emplace(name, timer);
        }
    }
    message_action_timers_.swap(timers);
    live_message_actions_ = actions;
}

void LoginHub::observe_message_statistics() noexcept {
    message_action_user_peak_ = std::max(message_action_user_peak_, sessions_.counts().ready);
    message_action_share_peak_ = std::max(message_action_share_peak_, sessions_.ready_share_totals().bytes);
}

void LoginHub::poll_message_actions(users::TimePoint now) {
    try {
        sync_message_actions(now);
        if (!live_message_actions_) { return; }
        for (const auto& [name, source] : *live_message_actions_) {
            if (!source.rule.interval_seconds) { continue; }
            auto& timer = message_action_timers_.at(name);
            if (now < timer.due) { continue; }
            timer.due = now + std::chrono::seconds(source.rule.interval_seconds);
            publish_message_action(source, nullptr, {}, now);
        }
    } catch (const std::bad_alloc&) {
        // Announcements are optional and must not interrupt the reactor.
    }
}

void LoginHub::run_message_actions(unsigned event, Peer& peer, std::string_view input, users::TimePoint now) {
    try {
        sync_message_actions(now);
        if (!live_message_actions_) { return; }
        for (const auto& [name, source] : *live_message_actions_) {
            if (source.rule.flags & event) { publish_message_action(source, &peer, input, now); }
        }
    } catch (const std::bad_alloc&) {}
}

void LoginHub::route_message_action(const hub::MessageActionSource& source, Peer& peer,
                                   std::string_view input, users::TimePoint now) {
    const auto auth = peer.lifecycle.authentication();
    const auto role = auth ? auth->role : accounts::Role::guest;
    const auto& rule = source.rule;
    if (!allowed(rule, role) || (rule.interval_seconds && security::role_rank(role) < security::role_rank(accounts::Role::operator_))) {
        (void)reply_to_command(peer, "You cannot use this message command.", OutputPolicy::best_effort);
        return;
    }
    if ((rule.flags & hub::broadcast) && (peer.lifecycle.chat_mute().public_chat ||
        !security::allows(role, security::Permission::public_chat, limits_.roles) ||
        feature_restricted(peer, bans::Feature::public_chat))) {
        (void)reply_to_command(peer, "You cannot broadcast this message.", OutputPolicy::best_effort);
        return;
    }
    if (!(rule.flags & hub::inline_text) && source.files.empty()) {
        (void)reply_to_command(peer, "Message source file is unavailable.", OutputPolicy::best_effort);
        return;
    }
    sync_message_actions(now);
    publish_message_action(source, &peer, input, now);
}

void LoginHub::preview_message_action(Peer& peer, std::string_view input, users::TimePoint now) {
    const auto first = input.find_first_not_of(' ');
    if (first == input.npos) {
        (void)reply_to_command(peer, "Use !messages preview <command> [arguments].");
        return;
    }
    input.remove_prefix(first);
    auto arguments = input;
    const auto name = hub::canonical_message_command(take_word(arguments));
    if (!hub::valid_message_command(name)) {
        (void)reply_to_command(peer, "Use !messages preview <command> [arguments].");
        return;
    }
    const auto& actions = limits_.hub_profile.message_actions;
    if (actions) {
        if (const auto found = actions->find(name); found != actions->end()) {
            const auto text = render_message_action(found->second, &peer, input, now);
            if (text.empty()) {
                (void)reply_to_command(peer, "Message preview is unavailable.");
                return;
            }
            auto reply = std::string(limits_.hub_profile.message("Message preview"));
            reply += '\n';
            reply += text;
            (void)send_command_reply(peer, reply);
            return;
        }
    }
    (void)reply_to_command(peer, "Message action not found.");
}

std::string LoginHub::render_message_action(const hub::MessageActionSource& source, const Peer* actor,
                                           std::string_view input, users::TimePoint now) const {
    const auto& rule = source.rule;
    const bool broadcast = (rule.flags & hub::broadcast) != 0;
    auto parameters = input;
    (void)take_word(parameters);
    parameters = tidy_parameters(parameters);
    const auto first_parameter = parameters.substr(0, parameters.find(' '));
    std::optional<UserLocation> location;
    const auto locate = [&]() -> const UserLocation& {
        if (!location) { location = actor && limits_.locate_user ? limits_.locate_user(actor->numeric_address) : UserLocation{}; }
        return *location;
    };
    std::string_view definition = rule.definition;
    if (!(rule.flags & hub::inline_text)) {
        auto file = source.files.find("");
        if (file == source.files.end()) {
            file = source.files.find(actor && !broadcast ? locate().country_code : "");
            if (file == source.files.end()) { file = source.files.find("XX"); }
        }
        if (file == source.files.end()) { return {}; }
        definition = file->second;
    }

    const auto& profile = limits_.hub_profile;
    const auto* user = actor ? &*actor->lifecycle.user() : nullptr;
    const auto auth = actor ? actor->lifecycle.authentication() : std::nullopt;
    const auto role = auth ? auth->role : accounts::Role::guest;
    const auto nickname = user ? std::string_view(user->identity().nickname()) : std::string_view{};
    const auto stats = hublist_statistics(now);
    const auto clock = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
    const auto day = std::chrono::floor<std::chrono::days>(clock);
    const std::chrono::year_month_day date(day);
    const std::chrono::hh_mm_ss time(clock - day);
    std::optional<std::size_t> active_users;
    const auto resolve = [&](std::string_view key) -> std::optional<std::string> {
        if (key == "USERS") { return std::to_string(stats.users); }
        if (key == "USERS_ACTIVE" || key == "USERS_PASSIVE") {
            if (!active_users) {
                active_users = static_cast<std::size_t>(std::ranges::count_if(peers_, [](const auto& item) {
                    const auto& peer = *item.second;
                    return peer.lifecycle.ready() && active(peer.lifecycle.user()->profile());
                }));
            }
            return std::to_string(key == "USERS_ACTIVE" ? *active_users : stats.users - *active_users);
        }
        if (key == "USERSPEAK") { return std::to_string(message_action_user_peak_); }
        if (key == "UPTIME") { return format_uptime(std::chrono::seconds(stats.uptime), profile); }
        if (key == "VERSION") { return std::string(dc24h::version); }
        if (key == "VERSION_DATE") { return std::string(dc24h::build_date); }
        if (key == "HUBNAME") { return profile.name; }
        if (key == "HUBTOPIC") { return profile.topic; }
        if (key == "HUBDESC") { return profile.description; }
        if (key == "TOTAL_SHARE") { return format_share(stats.shared_bytes); }
        if (key == "SHAREPEAK") { return format_share(message_action_share_peak_); }
        if (key == "ss") { return two_digits(static_cast<unsigned>(time.seconds().count())); }
        if (key == "mm") { return two_digits(static_cast<unsigned>(time.minutes().count())); }
        if (key == "HH") { return two_digits(static_cast<unsigned>(time.hours().count())); }
        if (key == "DD") { return two_digits(static_cast<unsigned>(date.day())); }
        if (key == "MM") { return two_digits(static_cast<unsigned>(date.month())); }
        if (key == "YY") { return std::to_string(static_cast<int>(date.year())); }
        if (!actor) { return {}; }
        if (key == "NICK") { return std::string(nickname); }
        if (key == "CLASS") { return std::to_string(security::role_rank(role).value_or(0)); }
        if (key == "CLASSNAME") { return std::string(profile.message(accounts::role_key(role))); }
        const auto& user_profile = user->profile();
        const auto& data = user_profile.data();
        if (key == "SHARE") { return format_share(data.shared_bytes.value_or(0)); }
        if (key == "SHARE_EXACT") { return std::to_string(data.shared_bytes.value_or(0)); }
        if (key == "MODE") { return std::string(profile.message(active(user_profile) ? "Active" : "Passive")); }
        // A public event may report public profile fields. Command arguments and
        // private connection metadata stay with the invoking recipient.
        if (key == "PARALL") { return broadcast ? std::string{} : std::string(parameters); }
        if (key == "PAR1") { return broadcast ? std::string{} : std::string(first_parameter); }
        if (key == "END1") { return broadcast ? std::string{} : std::string(input); }
        if (key == "IP" || key == "HOST") { return broadcast ? std::string{} : actor->numeric_address; }
        if (key == "CC") { return broadcast ? std::string{} : locate().country_code; }
        if (key == "CN") { return broadcast ? std::string{} : locate().country_name; }
        if (key == "CITY") { return broadcast ? std::string{} : locate().city; }
        if (key == "TLS") { return broadcast ? std::string{} : actor->tls_version; }
        const auto advertises = [&](std::string_view name) {
            return std::ranges::find(data.features, name) != data.features.end();
        };
        if (key == "CLI_TLS") {
            return std::string(profile.message(transfers::advertised_protocols(user_profile).adcs || advertises("ADC0") ? "Yes" : "No"));
        }
        if (key == "CLI_NAT") { return std::string(profile.message(advertises("NATT") || advertises("NAT0") ? "Yes" : "No")); }
        return {};
    };

    auto message = rule.flags & hub::substitute ? expand(definition, resolve) : std::string(definition);
    if (message.empty()) { return {}; }
    if (!rule.sender.empty()) {
        auto label = expand(rule.sender, [&](std::string_view key) -> std::optional<std::string> {
            return key == "NICK" || key == "PAR1" ? resolve(key) : std::nullopt;
        });
        if (!label.empty() && label.size() <= 256 && text::valid_public_text(label)) {
            message.insert(0, "[" + label + "] ");
        }
    }
    if (message.size() > hub::max_rendered_message_bytes || !text::valid_chat_text(message)) { return {}; }
    return message;
}

void LoginHub::publish_message_action(const hub::MessageActionSource& source, Peer* actor,
                                      std::string_view input, users::TimePoint now) {
    const auto role_of = [](const Peer& peer) {
        const auto auth = peer.lifecycle.authentication();
        return auth ? auth->role : accounts::Role::guest;
    };
    const auto& rule = source.rule;
    const bool broadcast = (rule.flags & hub::broadcast) != 0;
    const bool private_message = (rule.flags & hub::private_message) != 0;
    if (actor && !allowed(rule, role_of(*actor))) { return; }
    if (broadcast && actor) {
        auto& next = message_action_timers_.at(rule.command).next_broadcast;
        if (now < next) { return; }
        next = now + std::chrono::seconds(hub::min_message_interval_seconds);
    }
    const auto message = render_message_action(source, actor, input, now);
    if (message.empty()) { return; }
    const auto scope = private_message ? chat::Scope::private_chat : chat::Scope::public_chat;
    if (broadcast && limits_.chat.check(scope, message.size(), false)) { return; }

    SharedHubMessageFrame frame;
    if (!private_message || !bot_) {
        auto prepared = make_hub_message(message);
        const auto* ready = std::get_if<SharedHubMessageFrame>(&prepared);
        if (!ready) { return; }
        frame = *ready;
    }
    const auto deliver = [&](Peer& recipient) {
        if (!recipient.lifecycle.ready() || !allowed(rule, role_of(recipient))) { return; }
        if (frame) { (void)enqueue_shared(recipient, frame, OutputPolicy::best_effort); }
        else if (auto reply = bot_->private_message(recipient.session.sid(), message)) {
            (void)enqueue_prepared(recipient, std::move(reply->message), std::move(reply->wire),
                                   Completion::observe, OutputPolicy::best_effort);
        }
    };
    if (broadcast) {
        for (auto& [id, recipient] : peers_) { deliver(*recipient); }
    } else if (actor) {
        deliver(*actor);
    }
}

} // namespace dc24h::adc
