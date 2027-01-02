#include "output.hpp"
#include "commands.hpp"
#include "welcome.hpp"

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
            run_message_actions(hub::on_help, sender, message.parameters.front(), now);
            return;
        }
        if (command == HubCommand::hubinfo) {
            const auto& profile = limits_.hub_profile;
            if (input == "motd") {
                if (!motd_message_) {
                    notify("No message of the day is configured.");
                    return;
                }
                const auto& text = motd_message_->message().parameters.front();
                if (auto reply = bot_ ? bot_->private_message(sender.session.sid(), text) : std::nullopt) {
                    (void)enqueue_prepared(sender, std::move(reply->message), std::move(reply->wire), Completion::observe);
                } else {
                    (void)enqueue_shared(sender, motd_message_);
                }
                return;
            }
            if (input == "limits") {
                const auto range = profile.share_limits.effective(role);
                const auto declared = sender.lifecycle.user()->profile().data().shared_bytes.value_or(0);
                const auto bytes = [](std::int64_t size) { return std::to_string(size) + " B"; };
                const auto bound = [&](std::int64_t size) {
                    return size ? bytes(size) : std::string(profile.message("No limit"));
                };
                notify(message_field(profile, "Role", profile.message(accounts::role_key(role))) + '\n' +
                    message_field(profile, "Declared share", bytes(declared)) + '\n' +
                    message_field(profile, "Minimum share", bound(range.minimum)) + '\n' +
                    message_field(profile, "Maximum share", bound(range.maximum)));
                return;
            }
            if (has_arguments) {
                notify(hubinfo_usage);
                return;
            }
            const auto stats = hublist_statistics(now);
            const auto text = message_field(profile, "Hub", profile.name) + '\n' + message_field(profile, "Description", profile.description) +
                '\n' + message_field(profile, "Topic", profile.topic) + '\n' +
                message_field(profile, "Software", "dc24h.eu " + std::string(dc24h::version)) + '\n' +
                message_field(profile, "Uptime", format_uptime(std::chrono::seconds(stats.uptime), profile)) + '\n' +
                message_field(profile, "Users", std::to_string(stats.users) + " / " + std::to_string(stats.maximum_users)) + '\n' +
                message_field(profile, "Share", format_share(stats.shared_bytes));
            notify(text);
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
        } else if (!limits_.hub_commands->submit(std::make_shared<admin::HubCommandJob>(*actor, command, input))) {
            notify("The hub is processing another Owner command");
        }
    } catch (const std::bad_alloc&) {
        (void)sessions_.force_close(sender.lifecycle.id(), users::CloseCause::internal_error, now);
    }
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
    if (!peer.lifecycle.ready()) { return false; }
    text = limits_.hub_profile.message(text);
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
