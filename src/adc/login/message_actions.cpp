#include "output.hpp"
#include "welcome.hpp"

#include "dc24h/hub/message_template.hpp"
#include "dc24h/transfers/capabilities.hpp"

#include <charconv>

namespace dc24h::adc {
using namespace login_detail;
using hub::MessageActionTrigger;
using hub::MessageDeliveryFailure;

namespace {

bool allowed(const hub::MessageAction& rule, accounts::Role role) noexcept {
    const auto rank = security::role_rank(role);
    return rank && rank >= security::role_rank(rule.minimum) && rank <= security::role_rank(rule.maximum);
}

accounts::Role message_session_role(const users::Session& session) noexcept {
    const auto authentication = session.authentication();
    return authentication ? authentication->role : accounts::Role::guest;
}

bool matches_message_audience(const hub::MessageAction& rule, const users::Session& session) noexcept {
    return session.ready() && allowed(rule, message_session_role(session));
}

bool needs_recipient_country(const hub::MessageActionSource& source) noexcept {
    return (source.rule.flags & hub::localized_broadcast) && !source.files.empty() &&
        (source.files.size() > 1 || !source.files.contains("XX"));
}

std::string country_code(std::string_view input) {
    if (input.size() != 2) { return {}; }
    auto code = std::string(input);
    for (char& ch : code) {
        if (ch >= 'a' && ch <= 'z') { ch = static_cast<char>(ch - 'a' + 'A'); }
    }
    if (!hub::valid_message_country(code)) { return {}; }
    return code;
}

bool active(const users::Profile& profile) noexcept {
    const auto capabilities = transfers::client_capabilities(profile);
    return capabilities.tcp4 || capabilities.tcp6;
}

template<class Resolve>
std::string expand(std::string_view input, Resolve resolve) {
    std::string result;
    while (!input.empty()) {
        const auto placeholder = hub::message_placeholder(input);
        if (!placeholder || !placeholder->closed()) {
            if (input.size() > hub::max_rendered_message_bytes - result.size()) { return {}; }
            result.append(input);
            break;
        }
        const auto [start, end, key] = *placeholder;
        const auto value = resolve(key);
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

std::chrono::seconds remaining_seconds(users::TimePoint point, users::TimePoint now) noexcept {
    return std::chrono::ceil<std::chrono::seconds>(std::max(point, now) - now);
}

std::chrono::seconds next_message_run(const hub::MessageAction& rule, users::TimePoint due, users::TimePoint now,
                                     std::chrono::system_clock::time_point wall_now) noexcept {
    const auto remaining = std::max(due, now) - now;
    if (rule.schedule_window) {
        const auto proposed = wall_now + std::chrono::duration_cast<std::chrono::system_clock::duration>(remaining);
        const auto wait = rule.schedule_window->wait_at(proposed);
        if (wait > std::chrono::system_clock::duration::zero()) {
            // Use one clock's precision for the delay to an exact wall-clock opening.
            return std::chrono::ceil<std::chrono::seconds>(proposed + wait - wall_now);
        }
    }
    return std::chrono::ceil<std::chrono::seconds>(remaining);
}

MessageActionTrigger event_trigger(hub::MessageActionFlag event) noexcept {
    if (event == hub::on_topic_change) { return MessageActionTrigger::topic_change; }
    return event == hub::on_login ? MessageActionTrigger::login : MessageActionTrigger::help;
}

std::optional<std::chrono::minutes> announcement_snooze(std::string_view input) noexcept {
    if (input.empty() || input.size() > 4) { return std::nullopt; }
    unsigned minutes{};
    const auto [end, error] = std::from_chars(input.data(), input.data() + input.size(), minutes);
    if (error != std::errc{} || end != input.data() + input.size() || minutes < 1 || minutes > 1440) { return std::nullopt; }
    return std::chrono::minutes(minutes);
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

bool LoginHub::receives_optional_broadcast(const Peer& peer, const hub::MessageActionSource& source,
                                          users::TimePoint now) noexcept {
    if (!peer.receive_optional_broadcasts || now < peer.optional_broadcasts_snoozed_until) { return false; }
    const auto muted = std::ranges::find(peer.muted_announcements, source.rule.command, &Peer::MutedAnnouncement::command);
    return muted == peer.muted_announcements.end() || muted->generation != source.lifetime_generation;
}

void LoginHub::reply_message_notices(Peer& peer, std::string_view input, accounts::Role role, users::TimePoint now) {
    input = tidy_parameters(input);
    const auto operation = take_word(input);
    const auto argument = tidy_parameters(input);
    const auto& profile = limits_.hub_profile;
    const auto* actions = profile.message_actions.get();
    const auto state = [&](bool enabled) { return profile.message(enabled ? "On" : "Off"); };
    const auto global_state = [&] {
        const auto remaining = remaining_seconds(peer.optional_broadcasts_snoozed_until, now);
        const bool snoozed = peer.receive_optional_broadcasts && remaining.count() > 0;
        auto text = message_field(profile, "Optional announcements for this session", state(peer.receive_optional_broadcasts && !snoozed));
        if (snoozed) { text += '\n' + message_field(profile, "Announcements resume in", format_uptime(remaining, profile)); }
        return text;
    };
    if (argument.empty() && (operation.empty() || operation == "on" || operation == "off")) {
        if (!operation.empty()) {
            peer.receive_optional_broadcasts = operation == "on";
            peer.optional_broadcasts_snoozed_until = {};
        }
        (void)reply_to_command(peer, global_state());
        return;
    }
    if (operation == "snooze") {
        const auto duration = announcement_snooze(argument);
        if (!duration) {
            (void)reply_to_command(peer, "Use !hubinfo notices snooze <minutes> from 1 to 1440.");
            return;
        }
        if (peer.receive_optional_broadcasts) { peer.optional_broadcasts_snoozed_until = now + *duration; }
        (void)reply_to_command(peer, global_state());
        return;
    }
    if (operation == "reset" && argument.empty()) {
        peer.receive_optional_broadcasts = true;
        peer.optional_broadcasts_snoozed_until = {};
        peer.muted_announcements.clear();
        (void)reply_to_command(peer, "Optional announcement preferences reset.");
        return;
    }
    const auto visible = [&](const hub::MessageAction& rule) {
        return (rule.flags & hub::optional_broadcast) && !rule.is_paused() && allowed(rule, role);
    };
    if (operation == "list" && argument.empty()) {
        auto text = global_state();
        bool listed = false;
        if (actions) {
            for (const auto& [name, source] : *actions) {
                if (!visible(source.rule)) { continue; }
                text.append("\n").append(name).append(": ").append(state(receives_optional_broadcast(peer, source, now)));
                listed = true;
            }
        }
        if (!listed) { text.append("\n").append(profile.message("No optional announcements for your role.")); }
        (void)reply_to_command(peer, text);
        return;
    }
    const auto command = hub::canonical_message_command(argument);
    if ((operation != "on" && operation != "off" && operation != "preview") || !hub::valid_message_command(command)) {
        (void)reply_to_command(peer, "Use !hubinfo notices [list | on [command] | off [command] | preview <command> | snooze <minutes> | reset].");
        return;
    }
    if (!actions) {
        (void)reply_to_command(peer, "Optional announcement unavailable.");
        return;
    }
    const auto found = actions->find(command);
    if (found == actions->end() || !visible(found->second.rule)) {
        (void)reply_to_command(peer, "Optional announcement unavailable.");
        return;
    }
    if (operation == "preview") {
        const auto& source = found->second;
        const auto country = needs_recipient_country(source) && limits_.locate_user ?
            limits_.locate_user(peer.numeric_address).country_code : std::string{};
        MessageActionContext context{&peer, {}, now};
        auto body = render_message_action(source, context, country).text;
        if (peer.plain_notices) {
            if (auto plain = plain_notice_text(body)) { body = std::move(*plain); }
        }
        if (body.empty()) { (void)reply_to_command(peer, "Message preview is unavailable."); }
        else { (void)send_command_reply(peer, std::string(profile.message("Announcement preview")) + '\n' + body); }
        return;
    }
    auto& muted = peer.muted_announcements;
    std::erase_if(muted, [&](const auto& entry) {
        const auto current = actions->find(entry.command);
        return entry.command == command || current == actions->end() ||
            !(current->second.rule.flags & hub::optional_broadcast) || current->second.lifetime_generation != entry.generation;
    });
    if (operation == "off") { muted.push_back({command, found->second.lifetime_generation}); }
    (void)reply_to_command(peer, global_state() + '\n' +
        command + ": " + std::string(state(receives_optional_broadcast(peer, found->second, now))));
}

void LoginHub::sync_message_actions(users::TimePoint now) {
    const auto& actions = limits_.hub_profile.message_actions;
    if (actions == live_message_actions_) { return; }
    decltype(message_action_runtime_) runtime;
    if (actions) {
        for (const auto& [name, source] : *actions) {
            MessageActionRuntime state{};
            state.due = now + std::chrono::seconds(source.rule.interval_seconds);
            if (const auto previous = message_action_runtime_.find(name); previous != message_action_runtime_.end()) {
                const auto& old = live_message_actions_->at(name);
                if (old.lifetime_generation == source.lifetime_generation) {
                    state = previous->second;
                    if (old.schedule_generation != source.schedule_generation ||
                        old.rule.interval_seconds != source.rule.interval_seconds ||
                        old.rule.schedule_window != source.rule.schedule_window || old.rule.is_paused() != source.rule.is_paused()) {
                        state.due = now + std::chrono::seconds(source.rule.interval_seconds);
                    }
                }
            }
            runtime.emplace(name, state);
        }
    }
    message_action_runtime_.swap(runtime);
    live_message_actions_ = actions;
}

void LoginHub::observe_message_statistics() noexcept {
    message_action_user_peak_ = std::max(message_action_user_peak_, sessions_.counts().ready);
    message_action_share_peak_ = std::max(message_action_share_peak_, sessions_.ready_share_totals().bytes);
}

void LoginHub::poll_message_actions(users::TimePoint now, std::optional<std::chrono::system_clock::time_point> wall_now) {
    try {
        sync_message_actions(now);
        if (!live_message_actions_) { return; }
        for (const auto& [name, source] : *live_message_actions_) {
            if (!source.rule.interval_seconds || source.rule.is_paused()) { continue; }
            auto& state = message_action_runtime_.at(name);
            if (now < state.due) { continue; }
            if (source.rule.schedule_window) {
                if (!wall_now) { wall_now = std::chrono::system_clock::now(); }
                if (source.rule.schedule_window->wait_at(*wall_now) > std::chrono::system_clock::duration::zero()) { continue; }
            }
            state.due = now + std::chrono::seconds(source.rule.interval_seconds);
            publish_message_action(source, nullptr, {}, now, MessageActionTrigger::timer);
        }
    } catch (const std::bad_alloc&) {
        // Announcements are optional and must not interrupt the reactor.
    }
}

void LoginHub::run_message_actions(hub::MessageActionFlag event, Peer* actor, std::string_view input, users::TimePoint now) {
    try {
        sync_message_actions(now);
        if (!live_message_actions_) { return; }
        for (const auto& [name, source] : *live_message_actions_) {
            if ((source.rule.flags & event) && !source.rule.is_paused()) {
                publish_message_action(source, actor, input, now, event_trigger(event));
            }
        }
    } catch (const std::bad_alloc&) {}
}

void LoginHub::route_message_action(const hub::MessageActionSource& source, Peer& peer,
                                   std::string_view input, users::TimePoint now) {
    const auto role = message_session_role(peer.lifecycle);
    const auto& rule = source.rule;
    if (!allowed(rule, role) || (rule.interval_seconds && security::role_rank(role) < security::role_rank(accounts::Role::operator_))) {
        (void)reply_to_command(peer, "You cannot use this message command.", OutputPolicy::best_effort);
        return;
    }
    if (rule.is_paused()) {
        (void)reply_to_command(peer, "This message action is paused.", OutputPolicy::best_effort);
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
    publish_message_action(source, &peer, input, now, MessageActionTrigger::manual);
}

bool LoginHub::uses_message_actions(const std::shared_ptr<const hub::MessageActions>& actions) const noexcept {
    return limits_.hub_profile.message_actions == actions;
}

hub::MessageActionStatus LoginHub::message_action_status(const hub::MessageActionSource& source, users::TimePoint now,
                                                        std::chrono::system_clock::time_point wall_now) {
    sync_message_actions(now);
    const auto& rule = source.rule;
    const auto& state = message_action_runtime_.at(rule.command);
    hub::MessageActionStatus status;
    status.executions = state.executions;
    status.queued_deliveries = state.queued_deliveries;
    status.last_run = state.last_run;
    if (rule.interval_seconds && !rule.is_paused()) { status.next_run = next_message_run(rule, state.due, now, wall_now); }
    if (rule.flags & hub::broadcast) {
        status.cooldown = remaining_seconds(state.next_broadcast, now);
        auto& audience = status.audience.emplace();
        for (const auto& [id, recipient] : peers_) {
            if (!matches_message_audience(rule, recipient->lifecycle)) { continue; }
            if ((rule.flags & hub::optional_broadcast) && !receives_optional_broadcast(*recipient, source, now)) { ++audience.muted; }
            else { ++audience.eligible; }
        }
    }
    return status;
}

void LoginHub::reply_message_action_status(Peer& peer, std::string_view input, users::TimePoint now) {
    const auto name = hub::canonical_message_command(tidy_parameters(input));
    if (!name.empty() && !hub::valid_message_command(name)) {
        (void)reply_to_command(peer, "Use !messages status [command].");
        return;
    }
    sync_message_actions(now);
    const auto& profile = limits_.hub_profile;
    const auto t = [&](std::string_view key) { return profile.message(key); };
    const auto wall_now = std::chrono::system_clock::now();
    const auto summarize = [&](const hub::MessageActionSource& source) {
        const auto& rule = source.rule;
        const auto& state = message_action_runtime_.at(rule.command);
        const auto next = rule.interval_seconds && !rule.is_paused() ?
            format_uptime(next_message_run(rule, state.due, now, wall_now), profile) : std::string(t("No active timer"));
        return rule.command + "  " + std::string(t(rule.is_paused() ? "Paused" : "Enabled")) + " | " +
            message_field(profile, "Next timer run", next) + " | " +
            message_field(profile, "Executions", std::to_string(state.executions)) + " | " +
            message_field(profile, "Queued deliveries", std::to_string(state.queued_deliveries));
    };
    if (name.empty()) {
        if (!live_message_actions_ || live_message_actions_->empty()) {
            (void)reply_to_command(peer, "No message actions.");
            return;
        }
        std::string text;
        for (const auto& [command, source] : *live_message_actions_) {
            if (!text.empty()) { text += '\n'; }
            text += summarize(source);
        }
        (void)send_command_reply(peer, text);
        return;
    }
    if (live_message_actions_) {
        if (const auto found = live_message_actions_->find(name); found != live_message_actions_->end()) {
            const auto& source = found->second;
            const auto status = message_action_status(source, now, wall_now);
            const auto state = hub::message_source_state(source);
            const auto availability = state == "partial" ? "Available for some countries" :
                state == "available" ? "Available" : "Unavailable";
            const auto since = status.last_run ?
                format_uptime(std::chrono::duration_cast<std::chrono::seconds>(now - std::min(now, status.last_run->at)), profile) :
                std::string(t("Never"));
            const auto cooldown = status.cooldown ? format_uptime(*status.cooldown, profile) : std::string(t("Not applicable"));
            auto text = summarize(source) + '\n' +
                message_field(profile, "Message source", t(availability)) + '\n' +
                message_field(profile, "Time since last execution", since) + '\n' +
                message_field(profile, "Broadcast cooldown remaining", cooldown);
            if (source.rule.schedule_window) {
                text.append("\n").append(message_field(profile, "Schedule window (UTC)",
                    hub::message_schedule_spec(*source.rule.schedule_window)));
            }
            if (status.audience) {
                text.append("\n").append(message_field(profile, "Current broadcast audience", std::to_string(status.audience->eligible)));
                if (source.rule.flags & hub::optional_broadcast) {
                    text.append("\n").append(message_field(profile, "Muted sessions in range", std::to_string(status.audience->muted)));
                }
            }
            if (hub::missing_message_fallback(source)) { text.append("\n").append(t("Broadcasts need an XX fallback file.")); }
            if (status.last_run) {
                const auto& run = *status.last_run;
                text.append("\n").append(message_field(profile, "Queued / eligible in last run",
                    std::to_string(run.queued) + " / " + std::to_string(run.eligible)));
                constexpr std::array failure_labels{
                    "Missing message file", "Message could not be rendered", "Blocked by chat settings", "Output queue refused the message"
                };
                static_assert(failure_labels.size() == hub::message_delivery_failure_keys.size());
                for (std::size_t n = 0; n < run.failures.size(); ++n) {
                    if (run.failures[n]) {
                        text.append("\n").append(message_field(profile, failure_labels[n], std::to_string(run.failures[n])));
                    }
                }
                if (!run.completed) { text.append("\n").append(t("Last delivery run was interrupted.")); }
            }
            (void)send_command_reply(peer, text);
            return;
        }
    }
    (void)reply_to_command(peer, "Message action not found.");
}

void LoginHub::preview_message_action(Peer& peer, std::string_view input, users::TimePoint now, MessageActionPreview mode) {
    if (const auto first = input.find_first_not_of(' '); first != input.npos) { input.remove_prefix(first); }
    auto arguments = input;
    const auto name = hub::canonical_message_command(take_word(arguments));
    const auto sample = tidy_parameters(arguments);
    const bool timer = mode == MessageActionPreview::timer;
    const bool topic = mode == MessageActionPreview::topic_change;
    const bool country = mode == MessageActionPreview::country;
    const auto code = country ? country_code(sample) : std::string{};
    if (!hub::valid_message_command(name) || (timer && !sample.empty()) || (country && code.empty())) {
        const auto usage = country ? "Use !messages preview-country <command> <country code>." :
            topic ? "Use !messages preview-topic <command> [topic]." :
            timer ? "Use !messages preview-timer <command>." : "Use !messages preview <command> [arguments].";
        (void)reply_to_command(peer, usage);
        return;
    }
    if (topic && !hub::valid_hub_topic(sample)) {
        (void)reply_to_command(peer, "Invalid sample hub topic.");
        return;
    }
    const auto& actions = limits_.hub_profile.message_actions;
    if (actions) {
        if (const auto found = actions->find(name); found != actions->end()) {
            if (timer && !found->second.rule.interval_seconds) {
                (void)reply_to_command(peer, "This message action has no timer.");
                return;
            }
            if (topic && !(found->second.rule.flags & hub::on_topic_change)) {
                (void)reply_to_command(peer, "This message action does not run on topic changes.");
                return;
            }
            if (country && !(found->second.rule.flags & hub::localized_broadcast)) {
                (void)reply_to_command(peer, "This message action has no country-specific broadcast.");
                return;
            }
            const bool manual = mode == MessageActionPreview::manual;
            const auto topic_override = topic && !sample.empty() ? std::optional(sample) : std::nullopt;
            MessageActionContext context{manual ? &peer : nullptr, manual ? input : std::string_view{}, now, topic_override};
            const auto text = render_message_action(found->second, context, code).text;
            if (text.empty()) {
                (void)reply_to_command(peer, "Message preview is unavailable.");
                return;
            }
            const auto label = topic ? "Topic change preview" : timer ? "Timer preview" : "Message preview";
            auto reply = country ? message_field(limits_.hub_profile, "Country preview", code) :
                std::string(limits_.hub_profile.message(label));
            reply += '\n';
            reply += text;
            (void)send_command_reply(peer, reply);
            return;
        }
    }
    (void)reply_to_command(peer, "Message action not found.");
}

void LoginHub::run_message_action_timer(Peer& peer, std::string_view input, users::TimePoint now) {
    const auto name = hub::canonical_message_command(tidy_parameters(input));
    if (!hub::valid_message_command(name)) {
        (void)reply_to_command(peer, "Use !messages run-timer <command>.");
        return;
    }
    sync_message_actions(now);
    if (!live_message_actions_ || !live_message_actions_->contains(name)) {
        (void)reply_to_command(peer, "Message action not found.");
        return;
    }
    const auto& source = live_message_actions_->at(name);
    const auto interval = std::chrono::seconds(source.rule.interval_seconds);
    if (interval.count() == 0) {
        (void)reply_to_command(peer, "This message action has no timer.");
        return;
    }
    if (source.rule.is_paused()) {
        (void)reply_to_command(peer, "This message action is paused.");
        return;
    }
    auto& state = message_action_runtime_.at(name);
    constexpr auto cooldown = std::chrono::seconds(hub::min_message_interval_seconds);
    if (now < state.next_broadcast || (state.last_run && now < state.last_run->at + cooldown)) {
        (void)reply_to_command(peer, "This message action is in its broadcast cooldown.");
        return;
    }
    const auto queued = publish_message_action(source, nullptr, {}, now, MessageActionTrigger::timer_requested);
    if (queued > 0) { state.due = now + interval; }
    (void)reply_to_command(peer, message_field(limits_.hub_profile, "Queued deliveries", std::to_string(queued)));
}

std::string LoginHub::preview_hub_message(const hub::MessageActionSource& source, users::TimePoint now,
                                         std::optional<std::string_view> topic, std::string_view country) const {
    MessageActionContext context{nullptr, {}, now, topic};
    return render_message_action(source, context, country).text;
}

LoginHub::RenderedMessageAction LoginHub::render_message_action(const hub::MessageActionSource& source,
        MessageActionContext& context, std::string_view broadcast_country) const {
    const auto& rule = source.rule;
    const bool broadcast = (rule.flags & hub::broadcast) != 0;
    const auto* actor = context.actor;
    const auto input = context.input;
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
        const auto code = actor && !broadcast && !source.files.contains("") ?
            std::string_view(locate().country_code) : broadcast_country;
        const auto file = hub::message_action_file(source, code);
        if (file == source.files.end()) { return {{}, true}; }
        definition = file->second;
    }

    const auto& profile = limits_.hub_profile;
    const auto* user = actor ? &*actor->lifecycle.user() : nullptr;
    const auto role = actor ? message_session_role(actor->lifecycle) : accounts::Role::guest;
    const auto nickname = user ? std::string_view(user->identity().nickname()) : std::string_view{};
    const auto stats = hublist_statistics(context.now);
    const auto clock = std::chrono::floor<std::chrono::seconds>(context.wall_now);
    const auto day = std::chrono::floor<std::chrono::days>(clock);
    const std::chrono::year_month_day date(day);
    const std::chrono::hh_mm_ss time(clock - day);
    const auto resolve = [&](std::string_view key) -> std::optional<std::string> {
        const auto* variable = hub::message_variable(key);
        if (!variable || (!actor && variable->scope != hub::MessageVariableScope::hub)) { return {}; }
        if (broadcast && variable->scope == hub::MessageVariableScope::private_caller) { return std::string{}; }
        if (key == "USERS") { return std::to_string(stats.users); }
        if (key == "MAX_USERS") { return std::to_string(stats.maximum_users); }
        if (key == "FREE_USER_SLOTS") { return std::to_string(sessions_.capacity_usage().global.available()); }
        if (key == "USERS_ACTIVE" || key == "USERS_PASSIVE") {
            if (!context.active_users) {
                context.active_users = static_cast<std::size_t>(std::ranges::count_if(peers_, [](const auto& item) {
                    const auto& peer = *item.second;
                    return peer.lifecycle.ready() && active(peer.lifecycle.user()->profile());
                }));
            }
            return std::to_string(key == "USERS_ACTIVE" ? *context.active_users : stats.users - *context.active_users);
        }
        if (key == "USERSPEAK") { return std::to_string(message_action_user_peak_); }
        if (key == "UPTIME") { return format_uptime(std::chrono::seconds(stats.uptime), profile); }
        if (key == "VERSION") { return std::string(dc24h::version); }
        if (key == "VERSION_DATE") { return std::string(dc24h::build_date); }
        if (key == "HUBNAME") { return profile.name; }
        if (key == "HUBTOPIC") { return std::string(context.topic_override.value_or(profile.topic)); }
        if (key == "HUBDESC") { return profile.description; }
        if (key == "TOTAL_SHARE") { return format_share(stats.shared_bytes); }
        if (key == "TOTAL_FILES") { return std::to_string(sessions_.ready_share_totals().files); }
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
        if (key == "PARALL") { return std::string(parameters); }
        if (key == "PAR1") { return std::string(first_parameter); }
        if (key == "END1") { return std::string(input); }
        if (key == "IP" || key == "HOST") { return actor->numeric_address; }
        if (key == "CC") { return locate().country_code; }
        if (key == "CN") { return locate().country_name; }
        if (key == "CITY") { return locate().city; }
        if (key == "TLS") { return actor->tls_version; }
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
            const auto* variable = hub::message_variable(key);
            return variable && variable->sender ? resolve(key) : std::nullopt;
        });
        if (!label.empty() && label.size() <= 256 && text::valid_public_text(label)) {
            message.insert(0, "[" + label + "] ");
        }
    }
    if (message.size() > hub::max_rendered_message_bytes || !text::valid_chat_text(message)) { return {}; }
    return {std::move(message), false};
}

std::size_t LoginHub::publish_message_action(const hub::MessageActionSource& source, Peer* actor,
                                            std::string_view input, users::TimePoint now, MessageActionTrigger trigger) {
    const auto& rule = source.rule;
    const bool broadcast = (rule.flags & hub::broadcast) != 0;
    const bool private_message = (rule.flags & hub::private_message) != 0;
    if (actor && !allowed(rule, message_session_role(actor->lifecycle))) { return 0; }
    auto& state = message_action_runtime_.at(rule.command);
    if (broadcast && trigger != MessageActionTrigger::timer) {
        if (now < state.next_broadcast) { return 0; }
        state.next_broadcast = now + std::chrono::seconds(hub::min_message_interval_seconds);
    }
    kick_increment(state.executions);
    auto& run = state.last_run.emplace(hub::MessageActionRun{trigger, now});
    MessageActionContext context{actor, input, now};
    const auto scope = private_message ? chat::Scope::private_chat : chat::Scope::public_chat;
    struct PreparedAction {
        SharedHubMessageFrame frame;
        std::string bot_text;
        std::optional<MessageDeliveryFailure> failure;
        SharedHubMessageFrame plain_frame{};
    };
    const auto prepare = [&](std::string_view country) -> PreparedAction {
        auto [message, missing_source] = render_message_action(source, context, country);
        if (message.empty()) {
            return {{}, {}, missing_source ? MessageDeliveryFailure::missing_source : MessageDeliveryFailure::invalid_message};
        }
        if (broadcast && limits_.chat.check(scope, message.size(), false)) { return {{}, {}, MessageDeliveryFailure::chat_policy}; }
        if (private_message && bot_) { return {{}, std::move(message), {}}; }
        auto prepared = make_hub_message(message);
        const auto* ready = std::get_if<SharedHubMessageFrame>(&prepared);
        return ready ? PreparedAction{*ready, {}, {}} : PreparedAction{{}, {}, MessageDeliveryFailure::invalid_message};
    };
    const bool localized = needs_recipient_country(source) && limits_.locate_user;
    std::optional<PreparedAction> fallback;
    std::map<std::string_view, PreparedAction> variants;
    const auto prepared_for = [&](const Peer& recipient) -> PreparedAction& {
        if (localized) {
            const auto code = limits_.locate_user(recipient.numeric_address).country_code;
            const auto file = source.files.find(code);
            if (file != source.files.end() && file->first != "XX") {
                const auto [variant, inserted] = variants.try_emplace(file->first);
                if (inserted) { variant->second = prepare(file->first); }
                return variant->second;
            }
        }
        if (!fallback) { fallback = prepare({}); }
        return *fallback;
    };
    const auto deliver = [&](Peer& recipient) {
        if (!matches_message_audience(rule, recipient.lifecycle) ||
            ((rule.flags & hub::optional_broadcast) && !receives_optional_broadcast(recipient, source, now))) { return; }
        ++run.eligible;
        auto& prepared = prepared_for(recipient);
        if (prepared.failure) {
            ++run.failures[static_cast<std::size_t>(*prepared.failure)];
            return;
        }
        bool queued = false;
        if (prepared.frame) {
            if (recipient.plain_notices && !prepared.plain_frame) {
                prepared.plain_frame = plain_notice_packet(prepared.frame);
            }
            queued = enqueue_shared(recipient, recipient.plain_notices ? prepared.plain_frame : prepared.frame,
                OutputPolicy::best_effort);
        } else if (!prepared.bot_text.empty()) {
            const auto plain = recipient.plain_notices ? plain_notice_text(prepared.bot_text) : std::nullopt;
            const auto& content = plain ? *plain : prepared.bot_text;
            if (auto reply = bot_->private_message(recipient.session.sid(), content)) {
                queued = enqueue_prepared(recipient, std::move(reply->message), std::move(reply->wire),
                                           Completion::observe, OutputPolicy::best_effort);
            }
        }
        if (queued) {
            ++run.queued;
            kick_increment(state.queued_deliveries);
        } else {
            ++run.failures[static_cast<std::size_t>(MessageDeliveryFailure::output_rejected)];
        }
    };
    if (broadcast) {
        for (auto& [id, recipient] : peers_) { deliver(*recipient); }
    } else if (actor) {
        deliver(*actor);
    }
    run.completed = true;
    return run.queued;
}

} // namespace dc24h::adc
