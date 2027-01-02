#include "output.hpp"
#include "commands.hpp"
#include "welcome.hpp"
#include "dc24h/search/connectivity.hpp"

namespace dc24h::adc {
using namespace login_detail;
using admin::HubCommand;
using logging::JsonCategory;

bool LoginHub::bot_nickname_reserved(std::string_view nickname) const noexcept {
    return bot_ && (nickname == bot_->nickname || nickname == limits_.hub_profile.bot_nickname);
}

void LoginHub::poll_command_bot() {
    if (!bot_) { return; }
    const auto& profile = limits_.hub_profile;
    // Keep an occupied nickname with its current client. Once that client
    // leaves or renames, the reserved new name can be published safely.
    const bool rename = bot_->nickname != profile.bot_nickname && !sessions_.by_nickname(profile.bot_nickname);
    const bool describe = bot_->description != profile.bot_description;
    if (!rename && !describe) { return; }
    auto nickname = rename ? profile.bot_nickname : bot_->nickname;
    auto description = profile.bot_description;
    Message update{MessageType::broadcast, "INF", Command::inf, bot_->sid.str(), {}, {}, {}, 0};
    if (rename) { update.parameters.emplace_back("NI").append(nickname); }
    if (describe) { update.parameters.emplace_back("DE").append(description); }
    const auto frame = peers_.size() > 1 ? prepare_presence_frame(update) : nullptr;
    bot_->nickname = std::move(nickname);
    bot_->description = std::move(description);
    for (const auto& [id, peer] : peers_) {
        (void)id;
        if (!public_member(peer->lifecycle)) { continue; }
        try { (void)enqueue_presence(*peer, update, frame); }
        catch (const std::bad_alloc&) {
            check_model(sessions_.force_close(peer->lifecycle.id(), users::CloseCause::internal_error, users::Clock::now()));
        }
    }
}

bool LoginHub::addressed_to_bot(const Message& message) const noexcept {
    return bot_ && message.kind == Command::msg &&
        (message.type == MessageType::direct || message.type == MessageType::echo) &&
        message.target && Sid::parse(*message.target) == bot_->sid;
}

void LoginHub::route_hub_command(Id id, const Message& message, HubCommand command, users::TimePoint now,
                                bool plain_bot_message) {
    switch (command) {
    case HubCommand::kick: route_kick(id, message, now); return;
    case HubCommand::mute: case HubCommand::unmute: route_mute(id, message, now); return;
    case HubCommand::ban: case HubCommand::tempban: case HubCommand::unban: route_ban(id, message, now); return;
    case HubCommand::kickpause: route_ban(id, message, now); return;
    case HubCommand::warn: case HubCommand::kickcheck: case HubCommand::kickconfirm:
    case HubCommand::kicklater: case HubCommand::kickcancel: case HubCommand::kickwatch: case HubCommand::modstatus:
        route_moderation_command(id, message, command, now, plain_bot_message); return;
    default: break;
    }
    auto& sender = *peers_.at(id);
    try {
        const auto notify = [&](std::string_view description) {
            (void)reply_to_command(sender, description);
        };
        auto input = std::string_view(message.parameters.front());
        const auto name = take_word(input);
        const auto first_argument = input.find_first_not_of(' ');
        const bool has_arguments = first_argument != std::string_view::npos;
        const bool valid_flags = message.parameters.size() == 1 || plain_bot_message;
        const bool accepts_arguments = command == HubCommand::help || command == HubCommand::hubinfo ||
            command == HubCommand::webadmin || command == HubCommand::hublist || command == HubCommand::messages;
        if (!valid_flags || input.find('\n') != std::string_view::npos ||
            ((command == HubCommand::webadmin || command == HubCommand::hublist) && input.size() > hublist::max_bulk_target_bytes + 64) ||
            (command == HubCommand::messages && input.size() > 3100) ||
            (!accepts_arguments && has_arguments)) {
            notify(command == HubCommand::webadmin ? admin::webadmin_usage : "Use !help " + std::string(name));
            return;
        }
        const auto actor = authenticated_session(id);
        const auto role = actor ? actor->role : accounts::Role::guest;
        if (command == HubCommand::help || command == HubCommand::hubinfo) {
            input = has_arguments ? input.substr(first_argument, input.find_last_not_of(' ') - first_argument + 1)
                                  : std::string_view{};
        }
        if (command == HubCommand::help) {
            notify(hub_help(input, role, limits_));
            run_message_actions(hub::on_help, &sender, message.parameters.front(), now);
            return;
        }
        if (command == HubCommand::hubinfo) {
            reply_hub_info(sender, input, role, now);
            return;
        }
        if (command == HubCommand::banlist) {
            if (!actor || !security::allows(actor->role, security::Permission::ban_users, limits_.roles)) {
                notify("Ban list requires the users.ban permission");
            } else if (!limits_.moderation) {
                notify("Ban list unavailable");
            } else {
                auto job = std::make_shared<admin::LiveJob>();
                job->action = admin::LiveAction::banlist;
                job->actor_session = id;
                job->actor_account = actor->account_id.value();
                job->actor_role = actor->role;
                if (!limits_.moderation->submit(std::move(job))) { notify("Moderation busy"); }
            }
            return;
        }
        if (!actor || actor->role != accounts::Role::owner) {
            notify(command == HubCommand::webadmin ? "WebAdmin requires an authenticated Owner" :
                "This command requires an authenticated Owner");
            return;
        }
        if (!limits_.hub_commands) {
            notify("Hub administration unavailable");
            return;
        }
        if (command == HubCommand::messages && has_arguments) {
            auto arguments = input.substr(first_argument);
            const auto operation = take_word(arguments);
            if (operation == "preview" || operation == "preview-timer" || operation == "preview-topic" ||
                operation == "preview-country") {
                auto mode = MessageActionPreview::manual;
                if (operation == "preview-timer") { mode = MessageActionPreview::timer; }
                if (operation == "preview-topic") { mode = MessageActionPreview::topic_change; }
                if (operation == "preview-country") { mode = MessageActionPreview::country; }
                preview_message_action(sender, arguments, now, mode);
                return;
            }
            if (operation == "status") {
                reply_message_action_status(sender, arguments, now);
                return;
            }
            if (operation == "run-timer") {
                run_message_action_timer(sender, arguments, now);
                return;
            }
        }
        if (!limits_.hub_commands->submit(std::make_shared<admin::HubCommandJob>(*actor, command, input))) {
            notify("The hub is processing another Owner command");
        }
    } catch (const std::bad_alloc&) {
        (void)sessions_.force_close(sender.lifecycle.id(), users::CloseCause::internal_error, now);
    }
}

void LoginHub::reply_hub_info(Peer& peer, std::string_view topic, accounts::Role role, users::TimePoint now) {
    const auto& profile = limits_.hub_profile;
    const auto field = [&](std::string_view label, std::string_view value) { return message_field(profile, label, value); };
    const auto t = [&](std::string_view key) { return profile.message(key); };
    const auto notify = [&](std::string_view text) { (void)reply_to_command(peer, text); };
    const auto bytes = [](std::int64_t size) { return std::to_string(size) + " B"; };

    if (topic == "motd") {
        if (!motd_message_) {
            notify("No message of the day is configured.");
            return;
        }
        const auto& packet = peer.plain_notices ? plain_motd_message_ : motd_message_;
        const auto& text = packet->message().parameters.front();
        if (auto reply = bot_ ? bot_->private_message(peer.session.sid(), text) : std::nullopt) {
            (void)enqueue_prepared(peer, std::move(reply->message), std::move(reply->wire), Completion::observe);
        } else {
            (void)enqueue_shared(peer, packet);
        }
        return;
    }
    if (topic == "limits") {
        const auto range = profile.share_limits.effective(role);
        const auto declared = peer.lifecycle.user()->profile().data().shared_bytes.value_or(0);
        const auto bound = [&](std::int64_t size) { return size ? bytes(size) : std::string(t("No limit")); };
        notify(field("Role", t(accounts::role_key(role))) + '\n' + field("Declared share", bytes(declared)) + '\n' +
            field("Minimum share", bound(range.minimum)) + '\n' + field("Maximum share", bound(range.maximum)));
        return;
    }
    if (topic == "session") {
        const auto& user = *peer.lifecycle.user();
        const auto& data = user.profile().data();
        const auto ready = *peer.lifecycle.timeline().ready;
        const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(std::max(now, ready) - ready);
        const bool encrypted = peer.lifecycle.transport() == users::Transport::adcs;
        const auto tls = peer.tls_version.empty() ? t(encrypted ? "No data" : "No") : std::string_view(peer.tls_version);
        const auto number = [&](std::optional<std::int64_t> value) {
            return value ? std::to_string(*value) : std::string(t("No data"));
        };
        auto client = data.application;
        if (!client.empty() && !data.version.empty()) { client += ' '; }
        client += data.version;
        notify(field("Username", user.identity().nickname()) + '\n' + field("Role", t(accounts::role_key(role))) + '\n' +
            field("Connection protocol", encrypted ? "ADCS" : "ADC") + '\n' +
            field("Hub TLS", tls) + '\n' +
            field("Session duration", format_uptime(elapsed, profile)) + '\n' +
            field("Client", client.empty() ? t("No data") : std::string_view(client)) + '\n' +
            field("Declared files", number(data.shared_files)) + '\n' + field("Declared slots", number(data.slots)));
        return;
    }
    if (topic == "network") {
        const auto& user_profile = peer.lifecycle.user()->profile();
        const auto paths = search::reply_paths(user_profile);
        const bool ipv4 = peer.peer_address.bytes().front() == 4;
        const auto& endpoint = ipv4 ? paths.udp4 : paths.udp6;
        const auto port = peer.session.info()->integer(ipv4 ? "U4" : "U6");
        const auto declared = port && *port > 0 ? std::to_string(*port) : std::string(t("No data"));
        const auto reply_path = endpoint ? "UDP " + std::to_string(endpoint->port) : std::string(t("Through the hub"));
        const bool tcp_active = ipv4 ? paths.tcp4 : paths.tcp6;
        notify(field("Observed IP", peer.numeric_address) + '\n' + field("Address family", ipv4 ? "IPv4" : "IPv6") + '\n' +
            field("Connection protocol", peer.lifecycle.transport() == users::Transport::adcs ? "ADCS" : "ADC") + '\n' +
            field("Client TCP mode", t(tcp_active ? "Active" : "Passive")) + '\n' +
            field("Declared UDP port", declared) + '\n' + field("Search reply path", reply_path) + '\n' +
            field("External reachability", t("Unverified")));
        return;
    }
    if (topic == "chat") {
        const auto state = [&](bans::Feature feature, bool enabled, bool muted) {
            if (feature_restricted(peer, feature)) { return t("Restricted for this account"); }
            if (!enabled) { return t("Disabled by hub"); }
            return muted ? t("Muted for this session") : t("Available");
        };
        const auto& policy = limits_.chat;
        const auto mute = peer.lifecycle.chat_mute();
        constexpr std::array<std::string_view, 3> slow_mode_labels{"Off", "Observe only", "Enforced"};
        const auto mode = static_cast<std::size_t>(policy.guest_slow_mode);
        auto slow_mode = std::string(t(slow_mode_labels[mode]));
        if (policy.guest_slow_mode != chat::SlowMode::off) {
            slow_mode += " (" + std::to_string(policy.guest_slow_mode_interval.count()) + " s)";
        }
        notify(field("Public chat", state(bans::Feature::public_chat, policy.public_enabled, mute.public_chat)) + '\n' +
            field("Private chat", state(bans::Feature::private_chat, policy.private_enabled, mute.private_chat)) + '\n' +
            field("Action messages enabled", t(policy.actions_enabled ? "Yes" : "No")) + '\n' +
            field("Maximum chat message size", bytes(static_cast<std::int64_t>(policy.max_text_bytes))) + '\n' +
            field("Guest slow mode", slow_mode));
        return;
    }
    if (topic == "capacity") {
        const auto usage = sessions_.capacity_usage();
        const auto role_slots = usage.by_rank[security::role_rank(role).value_or(0)];
        const auto counts = [](const users::CapacityUsage::Slots& slots) {
            return std::to_string(slots.reserved) + " / " + std::to_string(slots.maximum);
        };
        const auto available = std::min({usage.sessions.available(), usage.global.available(), role_slots.available()});
        notify(field("Role", t(accounts::role_key(role))) + '\n' +
            field("Hub user slots reserved", counts(usage.global)) + '\n' +
            field("Role slots reserved", counts(role_slots)) + '\n' +
            field("Available slots for your role", std::to_string(available)));
        return;
    }
    if (topic == "peaks") {
        const auto totals = sessions_.ready_share_totals();
        notify(field("Online users", std::to_string(sessions_.counts().ready)) + '\n' +
            field("Peak online users", std::to_string(message_action_user_peak_)) + '\n' +
            field("Share", format_share(totals.bytes)) + '\n' +
            field("Peak share", format_share(message_action_share_peak_)) + '\n' +
            field("Total declared files", std::to_string(totals.files)));
        return;
    }
    auto preference = topic;
    const auto setting = take_word(preference);
    if (setting == "notices") {
        reply_message_notices(peer, preference, role, now);
        return;
    }
    if (setting == "display") {
        if (preference == "plain" || preference == "standard") {
            peer.plain_notices = preference == "plain";
        } else if (!preference.empty()) {
            notify("Use !hubinfo display [plain | standard].");
            return;
        }
        notify(field("Hub notice format", t(peer.plain_notices ? "Plain text" : "Standard")));
        return;
    }
    if (!topic.empty()) {
        notify(hubinfo_usage);
        return;
    }
    const auto stats = hublist_statistics(now);
    notify(field("Hub", profile.name) + '\n' + field("Description", profile.description) + '\n' +
        field("Topic", profile.topic) + '\n' + field("Software", "dc24h.eu " + std::string(dc24h::version)) + '\n' +
        field("Uptime", format_uptime(std::chrono::seconds(stats.uptime), profile)) + '\n' +
        field("Users", std::to_string(stats.users) + " / " + std::to_string(stats.maximum_users)) + '\n' +
        field("Share", format_share(stats.shared_bytes)));
}

std::optional<PreparedFrame> LoginHub::CommandBot::private_message(std::string_view target, std::string_view text) const {
    try {
        Message message{MessageType::direct, "MSG", Command::msg, sid.str(), std::string(target), {},
            make_msg_parameters(text, {sid, std::nullopt}), 1};
        auto encoded = serialize_msg(message);
        if (auto* wire = std::get_if<std::string>(&encoded)) {
            return PreparedFrame{std::move(message), std::move(*wire)};
        }
    } catch (const std::invalid_argument&) {
        // Unrepresentable text can be replaced by the caller's fallback.
    }
    return std::nullopt;
}

bool LoginHub::reply_to_command(Peer& peer, std::string_view text, OutputPolicy policy) {
    return send_command_reply(peer, limits_.hub_profile.message(text), policy);
}

bool LoginHub::send_command_reply(Peer& peer, std::string_view text, OutputPolicy policy) {
    if (!peer.lifecycle.ready()) { return false; }
    if (!bot_) {
        const auto prepared = make_hub_message(text);
        const auto* frame = std::get_if<SharedHubMessageFrame>(&prepared);
        return frame && enqueue_shared(peer, *frame, policy);
    }
    if (auto reply = bot_->private_message(peer.session.sid(), text)) {
        return enqueue_prepared(peer, std::move(reply->message), std::move(reply->wire), Completion::observe, policy);
    }
    if (policy == OutputPolicy::best_effort) { return false; }
    if (auto fallback = bot_->private_message(peer.session.sid(), limits_.hub_profile.message("Hub command reply unavailable"))) {
        (void)enqueue_prepared(peer, std::move(fallback->message), std::move(fallback->wire), Completion::observe);
    }
    return false;
}

std::size_t LoginHub::reply_to_command_chunk(Peer& peer, std::string_view text) {
    const auto budget = std::min({max_frame_bytes + 1, limits_.output_per_client - peer.queued,
                                  limits_.output_total - queued_});
    const auto send = [&](std::size_t length) {
        return reply_to_command(peer, text.substr(0, length), OutputPolicy::best_effort);
    };
    const auto limit = std::min(text.size(), budget);
    if (limit == text.size() && send(limit)) { return limit; }

    // Let the serializer account for escaping and framing. Keep whole rows
    // when they fit and split longer rows only on Unicode character boundaries.
    for (auto end = text.rfind('\n', limit); end != text.npos && end != 0; end = text.rfind('\n', end - 1)) {
        if (send(end)) { return end + 1; }
    }
    for (auto length = std::min(text.find('\n'), limit) / 2; length > 0; length /= 2) {
        while (length > 0 && (static_cast<unsigned char>(text[length]) & 0xC0) == 0x80) { --length; }
        if (length > 0 && send(length)) { return length; }
    }
    return 0;
}

std::optional<users::SessionId> LoginHub::poll_hub_commands() {
    if (!limits_.hub_commands) { return {}; }
    const auto job = limits_.hub_commands->take_reply();
    if (!job) { return {}; }
    if (logger_) {
        logger_->event_json(JsonCategory::admin, "hub_command_result", {
            {"actor_connection_id", job->actor.session_id.value()}, {"actor_account_id", job->actor.account_id.value()},
            {"command", hub_command_name(job->command)}, {"outcome", job->error.empty() ? "completed" : "failed"},
        });
    }
    if (authenticated_session(job->actor.session_id.value()) == job->actor) {
        const auto reply = job->error.empty() ? std::string_view(job->reply) : job->error;
        try { (void)reply_to_command(*peers_.at(job->actor.session_id.value()), reply); }
        catch (const std::bad_alloc&) {
            (void)sessions_.force_close(job->actor.session_id, users::CloseCause::internal_error, users::Clock::now());
        }
    }
    return job->restart ? std::optional{job->actor.session_id} : std::nullopt;
}


} // namespace dc24h::adc
