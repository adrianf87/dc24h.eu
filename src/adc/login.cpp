#include "dc24h/adc/login.hpp"
#include "dc24h/adc/hublist.hpp"
#include "dc24h/adc/sch.hpp"
#include "dc24h/adc/res.hpp"
#include "dc24h/adc/serializer.hpp"
#include "dc24h/adc/status.hpp"
#include "dc24h/adc/presence_flood.hpp"
#include "dc24h/adc/connection_errors.hpp"
#include "dc24h/adc/msg.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/security/moderation.hpp"
#include "dc24h/text/public_text.hpp"
#include "dc24h/transfers/protocol.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <deque>
#include <iomanip>
#include <limits>
#include <locale>
#include <new>
#include <sstream>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace dc24h::adc {
struct LoginHub::ReceiveAttempts {
    chat::Attempt chat;
    search::Attempt search;
    transfers::Attempt transfer;
    std::string_view outcome{};
};

struct LoginHub::Peer {
    struct Frame {
        struct Owned { Message message; std::string wire; };
        std::variant<Owned,SharedPublicChatFrame,SharedPrivateChatFrame,SharedHubMessageFrame,SharedSearchFrame,SharedResultFrame,SharedConnectionFrame,SharedStatusFrame> content;
        Completion completion;
        [[nodiscard]] const Message& message() const noexcept {
            return std::visit([](const auto& frame) -> const Message& {
                if constexpr (std::is_same_v<std::decay_t<decltype(frame)>, Owned>) { return frame.message; }
                else { return frame->message(); }
            }, content);
        }
        [[nodiscard]] std::string_view wire() const noexcept {
            return std::visit([](const auto& frame) -> std::string_view {
                if constexpr (std::is_same_v<std::decay_t<decltype(frame)>, Owned>) { return frame.wire; }
                else { return frame->wire(); }
            }, content);
        }
    };
    static security::AuthenticationAddress address_key(std::string_view address) {
        const auto key = security::AuthenticationAddress::parse(address);
        if (!key) { throw std::invalid_argument("Invalid authentication peer address"); }
        return *key;
    }
    Peer(std::shared_ptr<SidPool> pool, std::string_view address, const users::Session& model,
         const std::optional<chat::FloodLimits>& limits, const search::SecuritySettings& search_settings,
         const transfers::SecuritySettings& transfer_settings, bool ping)
        : session(std::move(pool), address, ping ? SupportPolicy{{"BASE", "TIGR", "PING"}} : SupportPolicy{}),
          peer_address(address_key(address)), numeric_address(address), lifecycle(model),
          search_guard(search_settings), search_permissions(search_settings.guests),
          transfer_permissions(transfer_settings.guests), transfer_guard(transfer_settings.flood) { if (limits) { anti_flood.emplace(*limits); } }
    ClientSession session;
    security::AuthenticationAddress peer_address;
    std::string numeric_address, tls_version;
    PasswordChallenge authentication;
    std::optional<std::uint64_t> pending_account;
    std::optional<accounts::AccountId> verified_account;
    accounts::Role authentication_role{accounts::Role::registered};
    const users::Session& lifecycle;
    std::deque<Frame> output;
    std::size_t offset{0};
    std::size_t queued{0};
    bool quit_queued{false};
    bool hub_info_sent{};
    unsigned rejection_status{};
    std::optional<chat::FloodGuard> anti_flood;
    search::SearchGuard search_guard;
    search::Permissions search_permissions;
    transfers::Permissions transfer_permissions;
    transfers::TransferGuard transfer_guard;
    PresenceGuard presence{};
};

struct LoginHub::CommandBot {
    // Its protocol SID is outside the pool used for real connections.
    static constexpr auto sid_value = max_sid_value;
    const Sid sid = *Sid::from_value(sid_value);
    const std::string cid;
    std::string nickname;
    std::string description;

    explicit CommandBot(const hub::Profile& profile)
        : cid(new_cid()), nickname(profile.bot_nickname), description(profile.bot_description) {}

    [[nodiscard]] Message information() const {
        return command_bot_information(sid, cid, nickname, description);
    }

    [[nodiscard]] Message private_message(std::string_view target, std::string text) const {
        const auto source = sid.str();
        return {MessageType::direct, "MSG", Command::msg, source, std::string(target), {},
            {std::move(text), "PM" + source}, 1};
    }

private:
    static std::string new_cid() {
        TigerDigest bytes{};
        if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) {
            throw std::runtime_error("Command bot CID generation failed");
        }
        return tiger_base32(bytes);
    }
};

namespace {
using admin::HubCommand;
using logging::JsonCategory;

struct FrameReport {
    std::string_view outcome{};
    std::uint64_t queued{}, unavailable{}, refused{}, canceled{}, queue_errors{};
};

void log_frame(logging::Logger& logger, std::string_view event, std::uint64_t id, users::Transport transport,
               const Message& message, std::size_t bytes, const FrameReport& report = {},
               std::string_view hub_command = {}) noexcept {
    const char type = static_cast<char>(message.type);
    const auto source = message.type != MessageType::udp && message.source
        ? std::string_view(*message.source) : std::string_view{};
    const auto status = message.kind == Command::sta && !message.parameters.empty() &&
        StatusCode::parse(message.parameters.front()) ? std::string_view(message.parameters.front()) : std::string_view{};
    logger.event_json(JsonCategory::adc, event, {
        {"connection_id", id}, {"transport", transport == users::Transport::adcs ? "ADCS" : "ADC"},
        {"command", message.kind == Command::unknown ? std::string_view("unknown") : std::string_view(message.command)},
        {"message_type", std::string_view(&type, 1)}, {"frame_bytes", bytes},
        {"source_sid", source}, {"target_sid", message.target ? std::string_view(*message.target) : std::string_view{}},
        {"adc_status_code", status}, {"hub_command", hub_command}, {"outcome", report.outcome},
        {"queued", report.queued}, {"unavailable", report.unavailable}, {"refused", report.refused},
        {"canceled", report.canceled}, {"queue_errors", report.queue_errors},
    });
}

struct HubCommandInfo {
    HubCommand command;
    std::string_view name, usage, summary;
};
constexpr HubCommandInfo hub_commands[]{
    {HubCommand::help, "!help", "!help [command]", "Show the commands you can use or help for one command."},
    {HubCommand::hubinfo, "!hubinfo", "!hubinfo", "Show the hub profile, software, uptime and user totals."},
    {HubCommand::sysinfo, "!sysinfo", "!sysinfo", "Show the operating system, CPU count, memory and uptime."},
    {HubCommand::webadmin, "!webadmin", "!webadmin [get config | get <key> | set <key> [value]]", "List or edit WebAdmin settings."},
    {HubCommand::hublist, "!hublist", admin::hublist_usage, "List or edit numbered directory registration entries and their limit."},
    {HubCommand::reload, "!reload", "!reload", "Reload the hub profile, user limits, hublist, welcome, MOTD, chat policy and idle timeout."},
    {HubCommand::restart, "!restart", "!restart", "Restart the hub with the saved configuration and disconnect all hub sessions."},
    {HubCommand::banlist, "!banlist", "!banlist", "List ban records in all states."},
    {HubCommand::kick, "+kick", "+kick <nickname> [reason]", "Disconnect a user."},
    {HubCommand::mute, "+mute", "+mute <nickname> [public|private|all]", "Mute a user's chat for this session."},
    {HubCommand::unmute, "+unmute", "+unmute <nickname> [public|private|all]", "Restore a user's chat for this session."},
    {HubCommand::ban, "+ban", "+ban <nick|account:id|cid:CID|ip:address> [reason]", "Create a permanent ban."},
    {HubCommand::tempban, "+tempban", "+tempban <nick|account:id|cid:CID|ip:address> <seconds> [reason]", "Create a temporary ban."},
    {HubCommand::unban, "+unban", "+unban <ban-id>", "Revoke a ban by its record ID."},
};

std::string_view hub_command_name(HubCommand command) noexcept {
    const auto found = std::ranges::find(hub_commands, command, &HubCommandInfo::command);
    return found == std::end(hub_commands) ? std::string_view{} : found->name;
}

std::string_view take_word(std::string_view& text) noexcept {
    const auto space=text.find(' ');
    const auto word=text.substr(0,space);
    text=space==std::string_view::npos?std::string_view{}:text.substr(space+1);
    return word;
}

const HubCommandInfo* find_hub_command(const Message& message, bool to_bot) noexcept {
    if (message.kind != Command::msg || (!to_bot && message.type != MessageType::broadcast) ||
        message.parameters.empty()) { return nullptr; }
    auto text = std::string_view(message.parameters.front());
    if (text.empty() || (text.front() != '!' && (to_bot || text.front() != '+'))) { return nullptr; }
    const auto name = take_word(text);
    for (const auto& entry : hub_commands) {
        if (entry.name == name) { return &entry; }
    }
    return nullptr;
}

bool command_visible(HubCommand command, accounts::Role role, const LoginLimits& limits) noexcept {
    using security::ModerationOperation;
    switch (command) {
    case HubCommand::help: case HubCommand::hubinfo: return true;
    case HubCommand::sysinfo: case HubCommand::webadmin: case HubCommand::hublist: case HubCommand::reload: case HubCommand::restart:
        return role == accounts::Role::owner && limits.hub_commands != nullptr;
    case HubCommand::banlist:
        return limits.moderation && security::allows(role, security::Permission::ban_users, limits.roles);
    case HubCommand::kick: return security::actor_may(ModerationOperation::kick, role, limits.roles);
    case HubCommand::mute: return security::actor_may(ModerationOperation::mute, role, limits.roles);
    case HubCommand::unmute: return security::actor_may(ModerationOperation::unmute, role, limits.roles);
    case HubCommand::ban: case HubCommand::tempban:
        return limits.moderation && security::actor_may(ModerationOperation::ban_cid, role, limits.roles);
    case HubCommand::unban:
        return limits.moderation && security::actor_may(ModerationOperation::ban_cid, role, limits.roles) &&
            security::actor_may(ModerationOperation::revoke_ban, role, limits.roles);
    }
    return false;
}

struct WebAdminHelp {
    std::string_view key, purpose;
};
constexpr WebAdminHelp webadmin_help[]{
    {"hub.name", "Display name sent to clients and hub directories."},
    {"hub.language", "Language of hub messages. Use !webadmin set język <code>, for example us or pl."},
    {"hub.description", "Public description of the hub."},
    {"hub.topic", "Public topic shown to connected clients."},
    {"hub.send_user_info", "Use 1 to send each user their connection details after login, or 0 to disable."},
    {"bot.nickname", "Nickname of the Owner bot that sends command replies. The default is dc24h.eu."},
    {"bot.description", "Public description of the command bot."},
    {"hublist.enabled", "Enable the hub directory features."},
    {"hublist.ping_enabled", "Reply to directory ADC PING requests when hublist support is enabled."},
    {"hublist.register_on_startup", "Announce to configured directories as soon as the hub is ready."},
    {"hublist.registration_interval", "Seconds between registration attempts. Use 0 to turn off timed registration."},
    {"hublist.address", "Public ADC or ADCS address of this hub sent to directories."},
    {"hublist.website", "Public website URL included in directory information."},
    {"hublist.network", "Public network name used to group affiliated hubs in directory information."},
    {"hublist.owner", "Public owner name included in directory information."},
    {"hublist.targets", "Complete directory URLs. A bulk write assigns them to positions in order."},
    {"hublist.published", "Optional fields the hub can include in directory information."},
    {"hublist.max_entries", "Maximum numbered registration entries. Change it with !hublist set max_entries <limit> or WebAdmin."},
    {"hublist.entries", "Numbered directory destinations. Edit them with !hublist or WebAdmin."},
    {"hublist.entries.address", "Directory host or a supported URL without a port. A bare host uses ADC."},
    {"hublist.entries.port", "The directory destination port from 1 to 65535."},
    {"certificates.hub", "Certificate source for the hub's ADCS listener."},
    {"certificates.webadmin", "Certificate source for the WebAdmin HTTPS listener."},
    {"tls.renewal", "Enable or disable the automatic TLS certificate renewal schedule."},
    {"webadmin.session_idle_timeout", "Seconds of inactivity before WebAdmin and its API expire the session (1-43200)."},
};

std::string share_help(const users::ShareSetting& setting) {
    std::string help = setting.field == &users::ShareRange::minimum ? "Minimum share " : "Maximum share ";
    if (setting.rank) { help.append("for ").append(accounts::role_key(accounts::role_catalog[*setting.rank])); }
    else { help += "for all roles"; }
    return help + ". Enter bytes or a unit such as GiB. Zero disables this bound.";
}

std::string user_capacity_help(const users::UserCapacityKey& setting) {
    if (!setting.rank) { return "Maximum users across all roles. Session and connection limits also apply."; }
    return "Maximum users with role " + std::string(accounts::role_key(accounts::role_catalog[*setting.rank])) +
        ". Zero disables this role's additional cap.";
}

std::string hub_help(std::string_view name, accounts::Role role, const LoginLimits& limits) {
    const auto t = [&](std::string_view text) { return limits.hub_profile.message(text); };
    std::string reply(t("Enter commands in the hub's main chat or send ! commands to the bot in a private message."));
    const bool owner_help = command_visible(HubCommand::webadmin, role, limits);
    if (name.empty()) {
        for (const auto& entry : hub_commands) {
            if (command_visible(entry.command, role, limits)) {
                reply.append("\n").append(entry.usage).append("  ").append(t(entry.summary));
            }
        }
        if (owner_help) { reply.append("\n!help api [key]  ").append(t("Explain WebAdmin settings.")); }
        return reply;
    }
    if (owner_help) {
        if (name == "api") {
            std::string descriptions(t("WebAdmin API settings"));
            for (const auto& entry : webadmin_help) {
                descriptions.append("\n").append(entry.key).append("= ").append(t(entry.purpose));
            }
            for (const auto& setting : users::share_settings()) {
                descriptions.append("\nusers.").append(setting.key()).append("= ").append(share_help(setting));
            }
            for (const auto& setting : users::user_capacity_keys()) {
                descriptions.append("\nusers.").append(setting.name()).append("= ").append(user_capacity_help(setting));
            }
            return descriptions;
        }
        auto key = name;
        if (key.starts_with("api ")) {
            key.remove_prefix(4);
            const auto first = key.find_first_not_of(' ');
            key = first == std::string_view::npos ? std::string_view{} : key.substr(first);
        }
        if (key.ends_with('=')) { key.remove_suffix(1); }
        if (key == "język" || key == "language") { key = "hub.language"; }
        for (const auto& entry : webadmin_help) {
            if (key == entry.key) { return std::string(entry.key).append("= ").append(t(entry.purpose)); }
        }
        if (key.starts_with("users.")) {
            if (const auto setting = users::share_setting(key.substr(6))) {
                return std::string(key) + "= " + share_help(*setting);
            }
            if (const auto setting = users::user_capacity_key(key.substr(6))) {
                return std::string(key) + "= " + user_capacity_help(*setting);
            }
        }
    }
    for (const auto& entry : hub_commands) {
        if ((name != entry.name && name != entry.name.substr(1)) || !command_visible(entry.command, role, limits)) { continue; }
        reply.append("\n").append(entry.usage).append("\n").append(t(entry.summary));
        if (entry.command == HubCommand::webadmin) {
            reply.append("\n").append(t("!webadmin get config lists editable settings and their current values."))
                .append(" ").append(t("Use !webadmin get <key> to read one value."))
                .append(" ").append(t("Use !webadmin set <key> <value> to save it. Omit the value to clear an optional setting."))
                .append("\n").append(t("Set a one-hour interval with !webadmin set hublist.registration_interval 3600"))
                .append("\n").append(t("Use !webadmin set język us or !webadmin set język pl to change the hub language."))
                .append("\n").append(t("Use !help api to read descriptions of the settings."));
        } else if (entry.command == HubCommand::hublist) {
            reply.append("\n").append(t("Each entry keeps its number. Add an address and port before registration."))
                .append(" ").append(t("Delete a field by giving its saved value, or delete the entire entry by number."))
                .append(" ").append(t("Use !hublist set max_entries <limit> to change how many positions are available."));
        }
        return reply;
    }
    return std::string(t("No help for that command. Use !help for available commands."));
}

std::string share_denial(users::ShareRange range, users::ShareViolation violation) {
    const bool below = violation == users::ShareViolation::below_minimum;
    const auto bound = below ? range.minimum : range.maximum;
    return (below ? "Share size is below the minimum of " : "Share size exceeds the maximum of ") +
        std::to_string(bound) + " bytes";
}

std::optional<std::uint64_t> moderation_number(std::string_view text) noexcept {
    std::uint64_t value{};
    if(text.empty()||text.front()=='0'){return {};}
    const auto [end,error]=std::from_chars(text.data(),text.data()+text.size(),value);
    if(error!=std::errc{}||end!=text.data()+text.size()||value==0||value>std::uint64_t(std::numeric_limits<std::int64_t>::max())){return {};}
    return value;
}
std::size_t message_bytes(const Message& message) noexcept {
    constexpr auto cap = max_frame_bytes + 1;
    if (message.parameters.size() > max_parameters || message.features.size() > max_feature_selectors) { return std::numeric_limits<std::size_t>::max(); }
    std::size_t bytes = 4;
    const auto add = [&](std::size_t size) { bytes = size >= cap - bytes ? cap : bytes + size; };
    if (message.source) { add(1); add(message.source->size()); }
    if (message.target) { add(1); add(message.target->size()); }
    if (!message.features.empty()) { add(1); }
    for (const auto& feature : message.features) { add(1); add(feature.name.size()); }
    for (const auto& field : message.parameters) { add(1); add(field.size()); }
    return bytes == cap ? std::numeric_limits<std::size_t>::max() : bytes;
}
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

void check_model(users::MutationResult result) {
    if (result) { throw std::logic_error("Session lifecycle transition rejected"); }
}
bool public_member(const users::Session& model) noexcept {
    return model.phase()==users::Phase::identified || model.phase()==users::Phase::ready;
}
users::CloseCause session_cause(CloseReason reason) noexcept {
    switch (reason) {
    case CloseReason::login_timeout: return users::CloseCause::login_timeout;
    case CloseReason::idle_timeout: return users::CloseCause::idle_timeout;
    case CloseReason::partial_frame_timeout: return users::CloseCause::partial_frame_timeout;
    case CloseReason::security_quota: return users::CloseCause::security_quota;
    case CloseReason::negotiation_limit: return users::CloseCause::negotiation_limit;
    case CloseReason::identity_limit: return users::CloseCause::identity_limit;
    case CloseReason::tls_closed: return users::CloseCause::tls_closed;
    case CloseReason::shutdown: return users::CloseCause::shutdown;
    }
    return users::CloseCause::internal_error;
}
std::string_view error_status(const ClientSessionError& error) {
    return std::visit([](auto value) -> std::string_view {
        using T = decltype(value);
        if constexpr (std::is_same_v<T, InfError>) { return inf_status_code(value); }
        else if constexpr (std::is_same_v<T, SupportError>) { return support_status_code(value); }
        else if constexpr (std::is_same_v<T, SidError>) { return sid_status_code(value); }
        else { return value == StateError::invalid_state || value == StateError::invalid_sequence ? "244" : "240"; }
    }, error);
}
std::string_view status_description(std::string_view code) noexcept {
    if (code == "211") { return "Hub session limit reached"; }
    if (code == "221") { return "Invalid nickname"; }
    if (code == "222") { return "Nickname already in use"; }
    if (code == "223") { return "Authentication failed"; }
    if (code == "224") { return "Client ID already in use"; }
    if (code == "227") { return "Invalid client identity"; }
    if (code == "243") { return "Required client information missing or invalid"; }
    if (code == "244") { return "Invalid connection state"; }
    if (code == "245") { return "Required feature missing"; }
    if (code == "246") { return "Invalid client address"; }
    if (code == "247") { return "No common session hash"; }
    if (code == "210") { return "Hub internal error"; }
    return "Protocol error";
}
} // namespace

LoginHub::LoginHub(LoginLimits limits, logging::Logger* logger, TransportObserver transport_changed)
    : limits_(limits), logger_(logger), authentication_limiter_(limits.authentication_limits),
    pool_(std::make_shared<SidPool>(limits.command_bot ? CommandBot::sid_value - 1 : max_sid_value)),
    bot_(limits.command_bot ? std::make_unique<CommandBot>(limits.hub_profile) : nullptr),
    transport_changed_(std::move(transport_changed)),
    sessions_(limits.users.bounded_by(limits.connections), transport_changed_), kick_core_(sessions_,limits.roles), mute_core_(sessions_,limits.roles), search_(sessions_,limits.search.tokens), search_router_(search_), result_router_(search_), transfers_(sessions_,limits.transfers,this), connection_router_(transfers_), status_router_(sessions_), chat_(sessions_), message_router_(chat_,limits.chat), hub_messages_(sessions_),
    welcome_message_(default_welcome(limits.welcome_text) ? SharedHubMessageFrame{} : welcome_packet(limits.welcome_text)), motd_message_(welcome_packet(limits.motd_text)),
    topic_message_(topic_packet(limits.hub_profile)), user_login_(sessions_), user_list_(sessions_), inf_updates_(sessions_), user_disconnect_(sessions_) {
    security::validate(limits.roles);
    search::validate_security(limits.search);
    transfers::validate_limits(limits.transfers.flood);
    if (limits.anti_flood) { chat::validate(*limits.anti_flood); }
    if (limits.connections == 0 || limits.connections > 65535 ||
        limits.output_per_client < 128 || limits.output_per_client > 16 * 1024 * 1024 ||
        limits.output_total < limits.output_per_client || limits.output_total > 256 * 1024 * 1024) {
        throw std::invalid_argument("Invalid login/output limits");
    }
    if (limits.hub_profile.user_capacity) { sessions_.set_user_capacity(*limits.hub_profile.user_capacity); }
}
LoginHub::~LoginHub() = default;

void LoginHub::connect(Id id, std::string_view address, users::Transport transport, users::TimePoint accepted) {
    const auto key = users::SessionId::from_value(id);
    if (!key) { throw std::logic_error("Zero login connection ID"); }
    const auto registered = sessions_.add(*key, transport, accepted, [&](const users::Session& model) {
        auto peer = std::make_unique<Peer>(pool_, address, model, limits_.anti_flood, limits_.search, limits_.transfers,
            limits_.hublist && limits_.hublist->pings());
        if (!peers_.try_emplace(model.id().value(), std::move(peer)).second) { throw std::logic_error("Duplicate protocol peer"); }
    });
    if (!std::holds_alternative<const users::Session*>(registered)) {
        throw std::logic_error("Duplicate, reused or excess login connection");
    }
    if (transport == users::Transport::adc) { check_model(sessions_.start_negotiation(*key, accepted)); }
}
void LoginHub::transport_ready(Id id, users::TimePoint now, std::string_view tls_version) {
    auto& peer = *peers_.at(id);
    peer.tls_version = tls_version;
    check_model(sessions_.start_negotiation(peer.lifecycle.id(), now));
}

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
            if (info && !enqueue(*peer, *info)) { continue; }
            if (changed_topic) { (void)enqueue_shared(*peer, announcement); }
        }
        catch (const std::bad_alloc&) {
            check_model(sessions_.force_close(peer->lifecycle.id(), users::CloseCause::internal_error, users::Clock::now()));
        }
    }
}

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
    bot_->nickname = std::move(nickname);
    bot_->description = std::move(description);
    for (const auto& [id, peer] : peers_) {
        (void)id;
        if (!public_member(peer->lifecycle)) { continue; }
        try { (void)enqueue(*peer, update); }
        catch (const std::bad_alloc&) {
            check_model(sessions_.force_close(peer->lifecycle.id(), users::CloseCause::internal_error, users::Clock::now()));
        }
    }
}

void LoginHub::update_hublist(std::shared_ptr<const hublist::Settings> settings) noexcept {
    limits_.hublist = std::move(settings);
    next_hublist_sample_ = {};
}

void LoginHub::update_chat(chat::Policy policy, std::optional<std::string> welcome, const std::optional<std::string>& motd) {
    auto next_welcome = default_welcome(welcome) ? SharedHubMessageFrame{} : welcome_packet(welcome);
    auto next_motd = welcome_packet(motd);
    message_router_.update_policy(policy);
    limits_.welcome_text = std::move(welcome);
    welcome_message_ = std::move(next_welcome);
    motd_message_ = std::move(next_motd);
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

bool LoginHub::enqueue_prepared(Peer& peer, const Message& message, std::string wire, Completion completion) {
    if (peer.lifecycle.immediate() || peer.quit_queued) { return false; }
    if (wire.size() > limits_.output_per_client - peer.queued || wire.size() > limits_.output_total - queued_) {
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::output_limit,users::Clock::now()));
        // Owner closes immediately without disturbing a pinned TLS front.
        return false;
    }
    const auto size = wire.size();
    const bool notify = peer.output.empty();
    peer.output.push_back({Peer::Frame::Owned{message, std::move(wire)}, completion});
    peer.queued += size;
    queued_ += size;
    if (notify && transport_changed_) { transport_changed_(peer.lifecycle.id()); }
    return true;
}
bool LoginHub::enqueue(Peer& peer, Message message, Completion completion) {
    if (peer.lifecycle.immediate() || peer.quit_queued) { return false; }
    auto encoded = serialize(message);
    auto* wire = std::get_if<std::string>(&encoded);
    if (!wire) { throw std::logic_error("Invalid locally generated ADC output"); }
    return enqueue_prepared(peer, message, std::move(*wire), completion);
}
template<class Packet>
bool LoginHub::enqueue_shared(Peer& peer, std::shared_ptr<const Packet> frame) {
    if (peer.lifecycle.immediate() || peer.lifecycle.closing() || peer.quit_queued) { return false; }
    const auto size=frame->wire().size();
    if (size>limits_.output_per_client-peer.queued || size>limits_.output_total-queued_) {
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::output_limit,users::Clock::now()));
        return false;
    }
    // No message copy or serialization per recipient; the front remains pinned
    // through partial TCP/TLS sends while other queues release their references.
    const bool notify = peer.output.empty();
    peer.output.push_back({std::move(frame),Completion::observe});
    peer.queued+=size;
    queued_+=size;
    if (notify && transport_changed_) { transport_changed_(peer.lifecycle.id()); }
    return true;
}
Message LoginHub::localized_status(StatusCode code, std::string_view text, std::optional<std::string_view> command) const {
    return make_status(code, limits_.hub_profile.message(text), command);
}

void LoginHub::reject(Peer& peer, std::string_view status, std::optional<std::string_view> command,
                      std::string_view description, users::CloseCause cause, users::TimePoint now, std::optional<std::int64_t> reconnect_after) {
    peer.authentication.cancel();
    if (peer.lifecycle.closing() || peer.lifecycle.immediate()) { return; }
    if (status.size() == 3 && std::ranges::all_of(status, [](char c) { return c >= '0' && c <= '9'; })) {
        peer.rejection_status = static_cast<unsigned>((status[0]-'0')*100 + (status[1]-'0')*10 + status[2]-'0');
    }
    check_model(sessions_.begin_close(peer.lifecycle.id(),cause,now));
    // Keep a possibly partially sent/TLS-pinned front, cancel all later ordinary
    // frames. Never mutate the immutable front pointer or its remaining length.
    while (peer.output.size() > 1) {
        queued_ -= peer.output.back().wire().size();
        peer.queued -= peer.output.back().wire().size();
        peer.output.pop_back();
    }
    std::optional<Sid> sid = Sid::parse(peer.session.sid());
    if (!sid && !peer.output.empty() && peer.output.front().message().kind == Command::sid) {
        // This already queued ISID must complete ahead of the terminal status.
        sid = Sid::parse(peer.output.front().message().parameters[0]);
    }
    description = limits_.hub_profile.message(description.empty() ? status_description(status) : description);
    auto terminal=make_status(*StatusCode::parse(status),description,command);
    if(status=="232"&&reconnect_after){terminal.parameters.push_back("TL"+std::to_string(*reconnect_after));}
    if (!enqueue(peer,std::move(terminal))) { return; }
    QuitOptions options{};
    options.message = description;options.reconnect_after=reconnect_after;
    if (sid && enqueue(peer, make_quit(*sid, options))) { peer.quit_queued = true; }
}
void LoginHub::close(Id id, CloseReason reason, users::TimePoint now) {
    auto& peer = *peers_.at(id);
    if (peer.lifecycle.phase() == users::Phase::accepted) {
        // An unready TLS transport cannot carry an application notice.
        check_model(sessions_.force_close(peer.lifecycle.id(),session_cause(reason),now));
        return;
    }
    try {
        switch (reason) {
        case CloseReason::login_timeout: reject(peer, "240", {}, "Login timed out", users::CloseCause::login_timeout, now); break;
        case CloseReason::idle_timeout: reject(peer, "230", {}, "Idle connection timed out", users::CloseCause::idle_timeout, now); break;
        case CloseReason::partial_frame_timeout: reject(peer, "240", {}, "Incomplete frame timed out", users::CloseCause::partial_frame_timeout, now); break;
        case CloseReason::security_quota: reject(peer, "240", {}, "Protocol resource limit exceeded", users::CloseCause::security_quota, now); break;
        case CloseReason::negotiation_limit: reject(peer, "240", {}, "Negotiation resource limit exceeded", users::CloseCause::negotiation_limit, now); break;
        case CloseReason::identity_limit: reject(peer, "240", {}, "Identity verification rate limit exceeded", users::CloseCause::identity_limit, now); break;
        case CloseReason::shutdown:
            peer.authentication.cancel();
            check_model(sessions_.begin_close(peer.lifecycle.id(), users::CloseCause::shutdown, now));
            break;
        case CloseReason::tls_closed:
            check_model(sessions_.begin_close(peer.lifecycle.id(), users::CloseCause::tls_closed, now));
            peer.authentication.cancel();
            queued_ -= peer.queued;
            peer.output.clear();
            peer.queued = peer.offset = 0;
            break;
        }
    } catch (const std::bad_alloc&) {
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,now));
    }
}
bool LoginHub::needs_identity_check(Id id, const Message& message) const {
    const auto& peer = *peers_.at(id);
    return !peer.lifecycle.closing() && !peer.lifecycle.immediate() && peer.session.state() == ConnectionState::identify &&
        !peer.session.info() && message.kind == Command::inf && message.command == "INF" &&
        message.type == MessageType::broadcast;
}
void LoginHub::relay(Id except, const Message& message) {
    for (auto& [id, peer] : peers_) {
        if (id != except && public_member(peer->lifecycle)) { (void)enqueue(*peer, message); }
    }
}

void LoginHub::receive(Id id, const Message& message, chat::FloodClock::time_point chat_now, std::size_t frame_bytes) {
    const auto found = peers_.find(id);
    const bool eligible = found != peers_.end() && !found->second->lifecycle.closing() && !found->second->lifecycle.immediate();
    const bool to_bot = addressed_to_bot(message);
    const auto* command = eligible ? find_hub_command(message, to_bot) : nullptr;
    const auto hub_command = command ? std::optional(command->command) : std::nullopt;
    const bool chat_message = !command && !to_bot && message.kind == Command::msg &&
        (message.type == MessageType::broadcast || message.type == MessageType::direct || message.type == MessageType::echo);
    const bool search_message = message.kind == Command::sch || message.kind == Command::res;
    const bool connection_request = message.kind == Command::ctm || message.kind == Command::rcm;
    ReceiveAttempts attempts{
        chat::Attempt(eligible && chat_message ? &chat_statistics_ : nullptr),
        search::Attempt(eligible && search_message ? &search_statistics_ : nullptr,
            message.kind == Command::res ? search::Kind::result : search::Kind::query),
        transfers::Attempt(eligible && connection_request ? &transfer_statistics_ : nullptr,
            message.kind == Command::ctm ? transfers::Operation::ctm : transfers::Operation::rcm),
    };
    try { receive_impl(id, message, chat_now, hub_command, attempts); }
    catch (const std::bad_alloc&) {
        if (message.kind != Command::sta && !connection_request) { throw; }
        // Include validation and terminal diagnostics in source fault isolation.
        attempts.transfer.outcome(transfers::Outcome::error);
        attempts.outcome = "error";
        if (found != peers_.end()) {
            check_model(sessions_.force_close(found->second->lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
        }
    }

    if (!logger_ || !logger_->connection_json_enabled() || found == peers_.end()) { return; }
    const auto& session = found->second->lifecycle;
    FrameReport report{attempts.outcome};
    if (!eligible) {
        report.outcome = "closing";
    } else if (chat_message) {
        const auto& [queued, unavailable, refused] = attempts.chat.deliveries();
        report = {chat::event_names[static_cast<std::size_t>(attempts.chat.event())], queued, unavailable, refused};
    } else if (search_message) {
        const auto& [queued, unavailable, refused, canceled] = attempts.search.deliveries();
        report = {search::outcome_names[static_cast<std::size_t>(attempts.search.outcome())], queued, unavailable, refused, canceled};
    } else if (connection_request) {
        const auto& [queued, refused, canceled, errors] = attempts.transfer.deliveries();
        report = {transfers::outcome_names[static_cast<std::size_t>(attempts.transfer.outcome())], queued, 0, refused, canceled, errors};
    } else if (report.outcome.empty() && (session.closing() || session.immediate())) {
        report.outcome = "closing";
    }
    log_frame(*logger_, "adc_received", id, session.transport(), message, frame_bytes, report,
              command ? command->name : std::string_view{});
}
void LoginHub::receive_impl(Id id, const Message& message, chat::FloodClock::time_point chat_now,
                            std::optional<HubCommand> command, ReceiveAttempts& attempts) {
    auto& peer = *peers_.at(id);
    if (peer.lifecycle.closing() || peer.lifecycle.immediate()) { return; }
    auto& [attempt, search_attempt, transfer_attempt, outcome] = attempts;
    if (peer.lifecycle.phase() == users::Phase::accepted) {
        throw std::logic_error("Application input before transport readiness");
    }
    const auto before = peer.session.state();
    const std::string fourcc(1, static_cast<char>(message.type));
    const std::string offending = fourcc + message.command;
    if (before == ConnectionState::normal && !peer.lifecycle.ready()) { reject(peer, "244", offending); return; }
    if (before != ConnectionState::identify && message.kind == Command::inf && message.type == MessageType::broadcast) {
        // Check prospective nickname before the session commits a live update.
        // Initial BINF must pass CID/PID verification before any nickname lookup.
        for (const auto& token : message.parameters) {
            const auto field = parse_named_parameter(token);
            if (field && field->name == "NI") {
                if (before == ConnectionState::normal && limits_.authentication &&
                    !limits_.authentication->allows_identity(field->value,*peer.session.info()->field("ID"),authenticated_account(id))) {
                    reject(peer,"223"); return;
                }
                const auto* found = sessions_.by_nickname(field->value);
                if (found ? found->id().value() != id : bot_nickname_reserved(field->value)) {
                    reject(peer, "222"); return;
                }
            }
        }
    }
    if (before == ConnectionState::normal && message.kind == Command::inf) {
        // Nickname collisions already returned. Login INF is not in NORMAL.
        // Denial does not apply, relay or disconnect. STA stays outside this block.
        const auto decision = peer.presence.admit(chat_now);
        if (!decision.allowed) {
            outcome = "rate_limited";
            if (decision.notify) {
                try { (void)enqueue(peer, localized_status(*StatusCode::parse("100"), "Presence update rate limit exceeded", offending)); }
                catch (const std::bad_alloc&) {
                    check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
                }
            }
            return;
        }
        std::optional<InfUpdateResult> update;
        try {
            update.emplace(inf_updates_.apply(peer.lifecycle.id(), peer.session, message, users::Clock::now(),
                limits_.hub_profile.share_limits));
            if (const auto* error = std::get_if<InfUpdateFailure>(&*update)) {
                if (const auto* violation = std::get_if<users::ShareViolation>(error)) {
                    const auto range = limits_.hub_profile.share_limits.effective(peer.session.info()->authenticated_role());
                    reject(peer, inf_update_status(*error), offending, share_denial(range, *violation));
                } else {
                    reject(peer, inf_update_status(*error), offending);
                }
                return;
            }
        } catch (const std::bad_alloc&) {
            check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
            return;
        }
        if (const auto& delta = std::get<AppliedInfUpdate>(*update).message) {
            outcome = "user_updated";
            if (logger_ && logger_->connection_json_enabled()) {
                const auto user = connection_diagnostic(id);
                logger_->event_json(JsonCategory::adc, "user_updated", {
                    {"connection_id", id}, {"sid", user.sid}, {"nickname", user.nickname},
                    {"client", user.client}, {"client_version", user.client_version},
                    {"changed_fields", delta->parameters.size()},
                });
            }
            relay(0, *delta);
        } else { outcome = "unchanged"; }
        return;
    }
    ClientSessionResult observation;
    try { observation=peer.session.observe(Direction::from_client,message); }
    catch (const std::bad_alloc&) {
        if (message.kind==Command::sch || message.kind==Command::res) {
            search_attempt.outcome(search::Outcome::error);
            check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));return;
        }
        if (message.kind==Command::ctm || message.kind==Command::rcm) {
            transfer_attempt.outcome(transfers::Outcome::error);
            check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));return;
        }
        if (message.kind!=Command::msg) { throw; }
        attempt.outcome(chat::Event::internal_error);
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
        return;
    }
    if (const auto error = observation) {
        const auto* state_error = std::get_if<StateError>(&*error);
        if (before == ConnectionState::normal && state_error && *state_error == StateError::unsupported_command) {
            outcome = "unsupported";
            (void)enqueue(peer, localized_status(*StatusCode::parse("125"), "Command not implemented", offending));
            return;
        }
        const auto code = error_status(*error);
        const auto* support_error = std::get_if<SupportError>(&*error);
        const auto feature = support_error && *support_error == SupportError::session_hash_removed ? "TIGR" : "BASE";
        reject(peer, code, code == "245" ? std::optional<std::string_view>{feature} : std::optional<std::string_view>{offending});
        return;
    }
    if (peer.session.state() == ConnectionState::disconnected) {
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::peer_status,users::Clock::now())); return;
    }
    if (before == ConnectionState::protocol && message.kind == Command::sup) {
        (void)enqueue(peer, *peer.session.support().initial_reply(), Completion::support);
    } else if (before == ConnectionState::verify && message.kind == Command::pas) {
        if (!peer.pending_account || peer.authentication.verify(message)) { reject(peer,"223"); return; }
        if (peer.session.approve_password(peer.authentication_role)) { reject(peer,"244"); return; }
        if (peer.authentication_role == accounts::Role::pinger) {
            peer.pending_account.reset();
            static const hublist::Settings default_hublist;
            const auto& settings = limits_.hublist ? *limits_.hublist : default_hublist;
            if (enqueue(peer, hublist_information(limits_.hub_profile, settings, hublist_statistics()))) {
                check_model(sessions_.begin_close(peer.lifecycle.id(), users::CloseCause::pinger_complete, users::Clock::now()));
            }
            return;
        }
        peer.verified_account = accounts::AccountId::from_value(*peer.pending_account);
        peer.pending_account.reset();
        complete_login(peer);
    } else if (message.kind == Command::inf) {
        const auto& metadata = *peer.session.info();
        // Initial INF validation is unconditional (even when account authentication
        // is disabled). Never enter guest admission or password verification
        // without the successful Tiger(PID)==CID proof.
        if (before == ConnectionState::identify) {
            if (!metadata.identity()) { reject(peer,"227",offending); return; }
            const auto* nickname = sessions_.by_nickname(*metadata.field("NI"));
            if (bot_nickname_reserved(*metadata.field("NI")) || (nickname && nickname->id().value() != id)) {
                reject(peer,"222"); return;
            }
        }
        const std::string cid(*metadata.field("ID"));
        const auto* duplicate = sessions_.by_cid(cid);
        if ((bot_ && cid == bot_->cid) || (duplicate && duplicate->id().value() != id)) { reject(peer, "224"); return; }
        if (before == ConnectionState::identify) {
            if(limits_.bans){if(const auto ban=limits_.bans->cid(cid,bans::Directory::now())){
                const auto left=ban->expires_at?std::max<std::int64_t>(1,*ban->expires_at-bans::Directory::now()):-1;
                reject(peer,ban->expires_at?"232":"231",{},"Access blocked",users::CloseCause::banned,users::Clock::now(),left);return;
            }}
            // The manager enforces this again on registration. Preflight before
            // welcome planning/queueing so a full hub discloses no user list.
            const auto nickname = *metadata.field("NI");
            if (sessions_.users_full() && !(limits_.authentication && limits_.authentication->is_pinger(nickname))) {
                reject(peer,"211",{},"Hub user limit reached"); return;
            }
            if (limits_.authentication) {
                try {
                    if (!authentication_limiter_.admit_ip(peer.peer_address,chat_now)) { limit_authentication(peer); return; }
                    auto decision = limits_.authentication->prepare(nickname,cid,peer.lifecycle.transport(),peer.authentication);
                    if (std::holds_alternative<DeniedAuthentication>(decision)) { reject(peer,"223"); return; }
                    if (auto* required = std::get_if<PasswordAuthentication>(&decision)) {
                        if (required->account_id == 0 || required->account_id > 9223372036854775807ULL || !accounts::account_role(required->role)) { reject(peer,"210"); return; }
                        if(limits_.bans){if(const auto ban=limits_.bans->account(required->account_id,bans::Directory::now())){
                            const auto left=ban->expires_at?std::max<std::int64_t>(1,*ban->expires_at-bans::Directory::now()):-1;
                            reject(peer,ban->expires_at?"232":"231",{},"Access blocked",users::CloseCause::banned,users::Clock::now(),left);return;
                        }}
                        if (!authentication_limiter_.admit_account(required->account_id,chat_now)) { limit_authentication(peer); return; }
                        if (required->challenge_deferred) {
                            auto issued = limits_.authentication->open_challenge(required->account_id,peer.authentication);
                            if (!issued) { reject(peer,"210"); return; }
                            required->challenge = std::move(*issued);
                        }
                        if (!peer.authentication.pending() || peer.session.approve_identity(IdentityMode::password_required)) { reject(peer,"210"); return; }
                        peer.pending_account = required->account_id;
                        peer.authentication_role = required->role;
                        (void)enqueue(peer,std::move(required->challenge),Completion::authentication);
                        return;
                    }
                } catch (const std::bad_alloc&) {
                    peer.authentication.cancel();
                    check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now())); return;
                } catch (const std::exception&) { reject(peer,"210"); return; }
            }
            if (peer.session.approve_identity(IdentityMode::guest)) { reject(peer, "240"); return; }
            complete_login(peer);
        }
    } else if (message.kind == Command::msg) {
        if (peer.anti_flood && (message.type == MessageType::broadcast || message.type == MessageType::direct || message.type == MessageType::echo)) {
            // Direction/state/source/known-field checks above take precedence.
            // Denied traffic never constructs a fanout plan or private echo.
            const auto decision = peer.anti_flood->admit(message.parameters[0].size(), chat_now);
            if (!decision.allowed) {
                outcome = "rate_limited";
                attempt.outcome(chat::Event::flood_limited);
                if (decision.notify) {
                    try {
                        constexpr std::string_view reason = "Chat message rate limit exceeded";
                        if (command && hub_command_name(*command).starts_with('!')) { (void)reply_to_command(peer, reason); }
                        else { (void)enqueue(peer, localized_status(*StatusCode::parse("100"), reason, offending)); }
                    }
                    catch (const std::bad_alloc&) {
                        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
                    }
                }
                return;
            }
        }
        if (command) { outcome = "hub_command"; route_hub_command(id, message, *command, chat_now); return; }
        if (addressed_to_bot(message)) {
            outcome = "bot_message_refused";
            (void)reply_to_command(peer, "The bot accepts only hub commands. Use !help.");
            return;
        }
        route_chat(id,message,attempt);
    } else if (message.kind == Command::sch) {
        receive_search(id, message, chat_now, search_attempt);
    } else if (message.kind == Command::res) {
        receive_result(id, message, chat_now, search_attempt);
    } else if (message.kind == Command::ctm || message.kind == Command::rcm) {
        receive_connection(id, message, chat_now, transfer_attempt);
    } else if (message.kind == Command::sta) {
        if (message.type != MessageType::hub) { route_status(id, message); }
    } else if (before == ConnectionState::normal && message.kind != Command::sup) {
        // Transfer handlers remain separate.
        outcome = "unsupported";
        (void)enqueue(peer, localized_status(*StatusCode::parse("125"), "Command not implemented", offending));
    }
}
std::size_t LoginHub::replace_bans(std::shared_ptr<const bans::Directory> policy) {
    if(!policy){throw std::invalid_argument("Missing ban snapshot");}
    limits_.bans=std::move(policy);
    const auto at=bans::Directory::now();
    std::size_t closed{};
    for(auto& [id,owned]:peers_){
        auto& peer=*owned;
        if(peer.lifecycle.closing()||peer.lifecycle.immediate()){continue;}
        auto decision=limits_.bans->ip(peer.peer_address,at);
        const auto merge=[&](const std::optional<bans::Decision>& candidate){
            if(candidate&&(!decision||(decision->expires_at&&(!candidate->expires_at||*candidate->expires_at>*decision->expires_at)))){decision=candidate;}
        };
        if(peer.session.info()){
            if(const auto cid=peer.session.info()->field("ID")){merge(limits_.bans->cid(*cid,at));}
        }
        if(const auto auth=peer.lifecycle.authentication()){merge(limits_.bans->account(auth->account_id.value(),at));}
        else if(peer.pending_account){merge(limits_.bans->account(*peer.pending_account,at));}
        else if(peer.verified_account){merge(limits_.bans->account(peer.verified_account->value(),at));}
        if(!decision){continue;}
        ++closed;
        const auto now=users::Clock::now();
        (void)search_.forget_searches(peer.lifecycle.id());
        if(peer.lifecycle.phase()==users::Phase::accepted){
            check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::banned,now));
            continue;
        }
        try {
            const auto left=decision->expires_at?std::max<std::int64_t>(1,*decision->expires_at-at):-1;
            reject(peer,decision->expires_at?"232":"231",{},"Access blocked",users::CloseCause::banned,now,left);
        }catch(const std::bad_alloc&){
            check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::banned,now));
        }
    }
    return closed;
}
void LoginHub::limit_authentication(Peer& peer) {
    reject(peer,"223",{}, {},users::CloseCause::authentication_limit);
}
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

std::optional<users::AuthSession> LoginHub::authenticated_session(Id id) const noexcept {
    const auto key = users::SessionId::from_value(id);
    return key ? sessions_.authenticated(*key) : std::nullopt;
}
std::optional<std::uint64_t> LoginHub::authenticated_account(Id id) const {
    const auto auth = authenticated_session(id);
    return auth ? std::optional<std::uint64_t>{auth->account_id.value()} : std::nullopt;
}
bool LoginHub::revoke_auth_session(Id id, users::TimePoint now) noexcept {
    const auto auth = authenticated_session(id);
    if (!auth || sessions_.force_close(auth->session_id,users::CloseCause::authentication_revoked,now)) { return false; }
    (void)search_.forget_searches(auth->session_id);
    return true;
}
bool LoginHub::role_allows(Id id, security::Permission permission) const noexcept {
    const auto key=users::SessionId::from_value(id);
    const auto* model=key?sessions_.find(*key):nullptr;
    if(!model||!model->ready()){return false;}
    const auto auth=model->authentication();
    return security::allows(auth?auth->role:accounts::Role::guest,permission,limits_.roles);
}
bool LoginHub::revoke_auth_session_as(Id actor, Id target, users::TimePoint now) noexcept {
    const auto source = authenticated_session(actor);
    const auto key=users::SessionId::from_value(target);
    const auto* destination=key?sessions_.find(*key):nullptr;
    if(actor==target||!source||!destination||!destination->ready()||now<source->established_at){return false;}
    const auto auth=destination->authentication();
    security::ModerationTarget view;
    view.subject=security::ModerationSubject::session;
    view.role=auth?auth->role:accounts::Role::guest;
    if(security::moderate(security::ModerationOperation::kick,{source->role},view,limits_.roles).refusal!=security::ModerationRefusal::none){return false;}
    if(sessions_.force_close(*key,users::CloseCause::authentication_revoked,now)){return false;}
    (void)search_.forget_searches(*key);return true;
}
void LoginHub::receive_connection(Id id, const Message& message, users::TimePoint now, transfers::Attempt& attempt) {
    auto& peer = *peers_.at(id);
    try {
        const auto command = std::string(1, static_cast<char>(message.type)) + (message.kind == Command::ctm ? "CTM" : "RCM");
        const auto limited = [&] {
            if (peer.transfer_guard.notice(now)) {
                (void)enqueue(peer, localized_status(*StatusCode::parse("100"), "Connection request rate limit exceeded", command));
            }
        };
        const auto bytes = message_bytes(message);
        // Session/state/source checks still run before admission.
        // Charge every valid request attempt before routing/policy diagnostics.
        if (!peer.transfer_guard.admit(transfers::Direction::outgoing, bytes, now)) {
            attempt.outcome(transfers::Outcome::rate_limited); limited(); return;
        }
        const auto refuse = [&](ConnectionRoutingError error) {
            const auto failure = connection_failure(error, message.kind);
            if (failure.action == FailureAction::reply) {
                (void)enqueue(peer, localized_status(*StatusCode::parse(failure.code), failure.description, command));
            } else if (failure.action == FailureAction::terminate) {
                reject(peer, failure.code, command, failure.description);
            } else {
                attempt.outcome(transfers::Outcome::error);
                check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
            }
        };
        auto prepared = connection_router_.prepare(peer.lifecycle.id(), message);
        if (const auto* error = std::get_if<ConnectionRoutingError>(&prepared)) { refuse(*error); return; }
        const auto& routed = std::get<RoutedConnection>(prepared);
        const auto target = peers_.find(routed.plan().target().value());
        if (target == peers_.end()) { (void)connection_router_.cancel(routed); refuse(ConnectionRoutingError::recipient_unavailable); return; }
        // All senders share this target lifetime's incoming budget. An E echo
        // is part of the same attempt, never an additional incoming request.
        if (!target->second->transfer_guard.admit(transfers::Direction::incoming, bytes, now)) {
            attempt.outcome(transfers::Outcome::recipient_limited);
            (void)connection_router_.cancel(routed); limited(); return;
        }
        const auto result = connection_router_.dispatch(routed, [&](users::SessionId recipient, const SharedConnectionFrame& frame) {
            const auto found = peers_.find(recipient.value());
            if (found == peers_.end()) { return false; }
            try { return enqueue_shared(*found->second, frame); }
            catch (const std::bad_alloc&) {
                attempt.queue_error();
                check_model(sessions_.force_close(recipient,users::CloseCause::internal_error,users::Clock::now())); return false;
            }
        });
        if (const auto* error = std::get_if<ConnectionRoutingError>(&result)) { refuse(*error); }
        else {
            const auto& report = std::get<ConnectionDispatchReport>(result);
            attempt.outcome(transfers::Outcome::routed);
            attempt.delivery(report.queued, report.refused, report.canceled);
        }
    } catch (const std::bad_alloc&) {
        attempt.outcome(transfers::Outcome::error);
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
    }
}
std::optional<transfers::Permissions> LoginHub::connection_permissions(users::SessionId id) const noexcept {
    const auto found = peers_.find(id.value());
    if (found == peers_.end() || !found->second->lifecycle.ready()) { return {}; }
    return found->second->transfer_permissions;
}
bool LoginHub::set_transfer_permissions(Id id, transfers::Permissions permissions) noexcept {
    const auto found = peers_.find(id);
    if (found == peers_.end() || !found->second->lifecycle.ready()) { return false; }
    found->second->transfer_permissions = permissions;
    return true;
}
bool LoginHub::set_search_permissions(Id id, search::Permissions permissions) noexcept {
    const auto found = peers_.find(id);
    if (found == peers_.end() || !found->second->lifecycle.ready()) { return false; }
    auto& peer = *found->second;
    if (peer.search_permissions.queries && !permissions.queries) { (void)search_.forget_searches(peer.lifecycle.id()); }
    peer.search_permissions = permissions;
    return true;
}
bool LoginHub::admit_search(Peer& peer, const Message& message, search::Operation operation, users::TimePoint now, search::Attempt& attempt) {
    std::string_view code = "100", description;
    if (const auto error = search::authorize(limits_.search,peer.search_permissions,operation)) {
        code = "125";
        description = *error == search::PermissionError::disabled ? "Search operation is disabled" : "Search operation not permitted";
    } else if (!peer.search_guard.admit(operation,message_bytes(message),now)) {
        description = "Search rate limit exceeded";
        attempt.outcome(search::Outcome::rate_limited);
    } else if (operation == search::Operation::result && limits_.search.require_result_token &&
        std::none_of(message.parameters.begin(),message.parameters.end(),[](const auto& value){return value.starts_with("TO");})) {
        description = "Search result token required";
    } else { return true; }
    if (peer.search_guard.notice(now)) {
        const auto command = std::string(1,static_cast<char>(message.type)) + message.command;
        (void)enqueue(peer,localized_status(*StatusCode::parse(code),description,command));
    }
    return false;
}
void LoginHub::receive_result(Id id, const Message& message, users::TimePoint now, search::Attempt& attempt) {
    auto& peer = *peers_.at(id);
    try {
        const auto command = std::string(1, static_cast<char>(message.type)) + "RES";
        const auto refuse = [&](ResultRoutingError error) {
            switch (error) {
            case ResultRoutingError::invalid_state: reject(peer,"244",command); break;
            case ResultRoutingError::wrong_source: reject(peer,"240",command); break;
            case ResultRoutingError::recipient_unavailable:
                attempt.delivery(0,1,0);
                (void)enqueue(peer,localized_status(*StatusCode::parse("140"),"Search result recipient unavailable",command)); break;
            case ResultRoutingError::inactive_search:
                (void)enqueue(peer,localized_status(*StatusCode::parse("100"),"Search result token is not active",command)); break;
            case ResultRoutingError::invalid_message:
                (void)enqueue(peer,localized_status(*StatusCode::parse("100"),"Invalid search result",command)); break;
            default:
                attempt.outcome(search::Outcome::error);
                check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now())); break;
            }
        };
        if (!admit_search(peer,message,search::Operation::result,now,attempt)) { return; }
        auto prepared = result_router_.prepare(peer.lifecycle.id(),message,now);
        if (const auto* error = std::get_if<ResultRoutingError>(&prepared)) { refuse(*error); return; }
        bool recipient_limited = false;
        const auto bytes = message_bytes(message);
        const auto report = result_router_.dispatch(std::get<RoutedResult>(prepared),[&](users::SessionId recipient,const SharedResultFrame& frame) {
            const auto found = peers_.find(recipient.value());
            if (found == peers_.end()) { return false; }
            if (!found->second->search_guard.admit(search::Operation::incoming_result,bytes,now)) { recipient_limited = true; return false; }
            try { return enqueue_shared(*found->second,frame); }
            catch (const std::bad_alloc&) {
                check_model(sessions_.force_close(recipient,users::CloseCause::internal_error,users::Clock::now())); return false;
            }
        },now);
        if (const auto* error = std::get_if<ResultRoutingError>(&report)) { refuse(*error); }
        else {
            const auto& count=std::get<search::DispatchReport>(report);
            attempt.outcome(recipient_limited?search::Outcome::recipient_limited:search::Outcome::routed);
            attempt.delivery(count.queued,count.unavailable,count.refused);
            if(recipient_limited && peer.search_guard.notice(now)) {
                (void)enqueue(peer,localized_status(*StatusCode::parse("100"),"Search recipient rate limit exceeded",command));
            }
        }
    } catch (const std::bad_alloc&) {
        attempt.outcome(search::Outcome::error);
        check_model(sessions_.force_close(peer.lifecycle.id(), users::CloseCause::internal_error, users::Clock::now()));
    }
}
void LoginHub::receive_search(Id id, const Message& message, users::TimePoint now, search::Attempt& attempt) {
    auto& peer = *peers_.at(id);
    try {
        if (!admit_search(peer,message,search::Operation::query,now,attempt)) { return; }
        auto result = search_router_.prepare(peer.lifecycle.id(),message,now);
        const auto command = std::string(1, static_cast<char>(message.type)) + "SCH";
        if (const auto* error = std::get_if<SearchRoutingError>(&result)) {
            switch (*error) {
            case SearchRoutingError::no_criteria: attempt.outcome(search::Outcome::ignored);return;
            case SearchRoutingError::invalid_state: reject(peer,"244",command); return;
            case SearchRoutingError::wrong_source: reject(peer,"240",command); return;
            case SearchRoutingError::recipient_unavailable:
                attempt.delivery(0,1,0);
                (void)enqueue(peer,localized_status(*StatusCode::parse("140"),"Search recipient unavailable",command)); return;
            case SearchRoutingError::duplicate_token:
                (void)enqueue(peer,localized_status(*StatusCode::parse("100"),"Search token already active",command)); return;
            case SearchRoutingError::search_limit:
                (void)enqueue(peer,localized_status(*StatusCode::parse("100"),"Active search limit reached",command)); return;
            default: (void)enqueue(peer,localized_status(*StatusCode::parse("100"),"Invalid search query",command)); return;
            }
        }
        const auto& routed = std::get<RoutedSearch>(result);
        const auto report = search_router_.dispatch(routed,[&](users::SessionId recipient,const SharedSearchFrame& frame) {
            const auto found = peers_.find(recipient.value());
            if (found == peers_.end()) { return false; }
            try { return enqueue_shared(*found->second,frame); }
            catch (const std::bad_alloc&) {
                check_model(sessions_.force_close(recipient,users::CloseCause::internal_error,users::Clock::now())); return false;
            }
        },now);
        if (std::holds_alternative<SearchRoutingError>(report)) {
            attempt.outcome(search::Outcome::error);
            (void)search_router_.cancel(routed);
            check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
        } else {
            const auto& count=std::get<search::DispatchReport>(report);
            attempt.outcome(search::Outcome::routed);
            attempt.delivery(count.queued,count.unavailable,count.refused,count.canceled);
        }
    } catch (const std::bad_alloc&) {
        attempt.outcome(search::Outcome::error);
        (void)search_.forget_searches(peer.lifecycle.id());
        check_model(sessions_.force_close(peer.lifecycle.id(), users::CloseCause::internal_error, users::Clock::now()));
    }
}

namespace {
void kick_increment(std::uint64_t& value) noexcept { if(value!=std::numeric_limits<std::uint64_t>::max()){++value;} }
constexpr std::array<std::string_view, 6> kick_outcomes{
    "applied", "forbidden", "unavailable", "invalid_time", "invalid_reason", "resources"};
constexpr std::array<std::string_view, 6> mute_outcomes{
    "applied", "forbidden", "unavailable", "invalid_time", "invalid_scope", "resources"};
}
admin::KickError LoginHub::kick(Id actor,Id target,std::string_view reason,users::TimePoint now) {
    const auto result = kick_impl(actor, {}, target, reason, now);
    if (logger_) {
        logger_->event_json(JsonCategory::admin, "kick", {
            {"actor_connection_id", actor}, {"target_connection_id", target},
            {"outcome", kick_outcomes[static_cast<std::size_t>(result)]},
        });
    }
    return result;
}
admin::KickError LoginHub::kick_verified(admin::VerifiedKickActor actor,Id target,std::string_view reason,users::TimePoint now) {
    const auto result = kick_impl({}, actor, target, reason, now);
    if (logger_) {
        logger_->event_json(JsonCategory::admin, "kick", {
            {"actor_account_id", actor.account.value()}, {"target_connection_id", target},
            {"outcome", kick_outcomes[static_cast<std::size_t>(result)]},
        });
    }
    return result;
}
admin::KickError LoginHub::kick_impl(std::optional<Id> actor,std::optional<admin::VerifiedKickActor> verified,
                                    Id target,std::string_view reason,users::TimePoint now) {
    using admin::KickError;auto& stats=kick_statistics_.values;kick_increment(stats[0]);
    const auto source=actor?users::SessionId::from_value(*actor):std::nullopt;
    const auto destination=users::SessionId::from_value(target);
    const auto denied=[&](KickError error){kick_increment(stats[2]);return error;};
    if((!source&&!verified)||!destination){return denied(KickError::unavailable);}
    const auto permission=verified?kick_core_.check_verified(*verified,*destination):kick_core_.check(*source,*destination,now);
    if(permission!=KickError::none){return denied(permission);}
    bool committed=false;
    try {
        if(reason.size()>admin::max_kick_reason_bytes||!text::valid_public_text(reason)){return denied(KickError::invalid_reason);}
        if(reason.empty()){reason=limits_.hub_profile.message("Kicked from hub");}
        auto& peer=*peers_.at(target);
        const auto actor_sid=actor?Sid::parse(session_model(*actor).identity()->sid()):std::nullopt;
        const auto target_sid=Sid::parse(peer.lifecycle.identity()->sid());
        if((actor&&!actor_sid)||!target_sid){return denied(KickError::unavailable);}
        auto status=make_status(*StatusCode::parse("230"),reason);
        QuitOptions options;options.initiator=actor_sid;options.message=reason;options.reconnect_after=0;
        auto quit=make_quit(*target_sid,options);
        const auto error=verified?kick_core_.apply_verified(*verified,*destination,now):kick_core_.apply(*source,*destination,now);
        if(error!=KickError::none){return denied(error);}
        committed=true;kick_increment(stats[1]);
        (void)search_.forget_searches(*destination);
        // Preserve the TLS-pinned/partially-sent front, cancel later traffic.
        // The terminal IQUI is the final frame; normal routing now denies target.
        while(peer.output.size()>1){queued_-=peer.output.back().wire().size();peer.queued-=peer.output.back().wire().size();peer.output.pop_back();}
        if(!enqueue(peer,std::move(status))||!enqueue(peer,std::move(quit))){kick_increment(stats[4]);}
        else{peer.quit_queued=true;}
        return KickError::none;
    }catch(const std::bad_alloc&){
        if(committed){
            kick_increment(stats[4]);
            (void)sessions_.force_close(*destination,users::CloseCause::internal_error,now);
            return KickError::none;
        }
        kick_increment(stats[3]);return KickError::resources;
    }
}
void LoginHub::poll_moderation() {
    if(!limits_.moderation){return;}
    using admin::LiveState;using admin::LiveAction;
    for(const auto& job:limits_.moderation->snapshot()){
        if(!job){continue;}
        const auto state=job->state.load();
        if(state==LiveState::prepared){
            // Only the reactor can make the kick effective. Re-resolve the
            // original actor and target lifetimes after the durable intent.
            const auto actor=authenticated_session(job->actor_session);
            job->succeeded=actor&&actor->account_id.value()==job->actor_account&&actor->role==job->actor_role&&
                kick(job->actor_session,job->target,job->reason)==admin::KickError::none;
            job->state.store(LiveState::finish);
        }else if(state==LiveState::complete||state==LiveState::failed){
            const auto actor=authenticated_session(job->actor_session);
            if(actor&&actor->account_id.value()==job->actor_account){
                auto& peer=*peers_.at(job->actor_session);
                try {
                    const bool success=state==LiveState::complete&&job->succeeded;
                    if (job->action == LiveAction::banlist) {
                        if (actor->role == job->actor_role) {
                            // Drain earlier output before queuing the next bounded page.
                            if (!peer.output.empty()) { continue; }
                            const auto reply = success ? std::string_view(job->reply) : "Ban list unavailable";
                            if (reply_to_command(peer, reply) && success && job->ban_cursor != 0) {
                                job->state.store(LiveState::queued);
                                continue;
                            }
                        }
                    } else {
                        std::string description;
                        if(state==LiveState::failed){description="Moderation not confirmed; inspect audit before retrying";}
                        else if(!success){description="Moderation refused";}
                        else if(job->action==LiveAction::kick){description="User kicked; audit saved";}
                        else if(job->action==LiveAction::ban){description="Ban saved; ID "+std::to_string(job->record_id);}
                        else{description="Ban revoked; ID "+std::to_string(job->record_id);}
                        (void)enqueue(peer,localized_status(*StatusCode::parse(success?"000":"100"),description,"BMSG"));
                    }
                }catch(const std::bad_alloc&){(void)sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now());}
            }
            if (logger_) {
                constexpr std::array<std::string_view, 4> action_names{"ban", "unban", "kick", "banlist"};
                const auto outcome = state == LiveState::failed ? "unconfirmed" : (job->succeeded ? "completed" : "refused");
                logger_->event_json(JsonCategory::admin, "moderation_result", {
                    {"action", action_names[static_cast<std::size_t>(job->action)]}, {"outcome", outcome},
                    {"actor_connection_id", job->actor_session}, {"actor_account_id", job->actor_account},
                    {"record_id", job->record_id},
                });
            }
            limits_.moderation->release(job);
        }
    }
}
void LoginHub::route_ban(Id id,const Message& message,users::TimePoint now) {
    auto& sender=*peers_.at(id);
    try {
        const auto notify=[&](std::string_view code,std::string_view description){
            (void)enqueue(sender,localized_status(*StatusCode::parse(code),description,"BMSG"));
        };
        const auto actor=authenticated_session(id);
        if(!actor||!security::actor_may(security::ModerationOperation::ban_cid,actor->role,limits_.roles)){
            notify("125","Ban denied");return;
        }
        if(!limits_.moderation){notify("100","Moderation storage unavailable");return;}
        if(message.parameters.size()!=1){notify("100","Invalid ban command");return;}
        std::string_view input=message.parameters[0];
        const auto command=take_word(input);
        const auto subject=take_word(input);
        auto job=std::make_shared<admin::LiveJob>();
        job->actor_session=id;job->actor_account=actor->account_id.value();job->actor_role=actor->role;
        if(command=="+unban"){
            const auto ban_id=moderation_number(subject);
            if(!ban_id||!input.empty()){notify("100","Use +unban <ban-id>");return;}
            job->action=admin::LiveAction::unban;job->target=*ban_id;
        }else{
            if(subject.empty()){notify("100","Use +ban <nick|account:id|cid:CID|ip:address> [reason]");return;}
            if(command=="+tempban"){
                const auto duration=moderation_number(take_word(input));
                if(!duration||*duration>bans::max_duration_seconds){notify("100","Use +tempban <target> <seconds> [reason]");return;}
                job->duration=*duration;
            }
            if(input.empty()){input="Banned from hub";}
            if(input.size()>256||!text::valid_public_text(input)){notify("100","Invalid ban reason");return;}
            job->reason=input;job->action=admin::LiveAction::ban;
            if(subject.starts_with("account:")){job->kind=bans::Kind::account;job->subject=subject.substr(8);}
            else if(subject.starts_with("cid:")){job->kind=bans::Kind::cid;job->subject=subject.substr(4);}
            else if(subject.starts_with("ip:")){job->kind=bans::Kind::ip;job->subject=subject.substr(3);}
            else {
                const auto* target=sessions_.by_nickname(subject);
                if(!target||!target->ready()||kick_core_.check(sender.lifecycle.id(),target->id(),now)!=admin::KickError::none){
                    notify("125","Target unavailable or ban denied");return;
                }
                if(const auto auth=target->authentication()){
                    job->kind=bans::Kind::account;job->subject=std::to_string(auth->account_id.value());
                }else {
                    const auto& peer=*peers_.at(target->id().value());
                    const auto cid=peer.session.info()?peer.session.info()->field("ID"):std::nullopt;
                    if(!cid){notify("100","Target identity unavailable");return;}
                    job->kind=bans::Kind::cid;job->subject=*cid;
                }
            }
            const auto canonical=bans::canonical_subject(job->kind,job->subject);
            if(!canonical){notify("100","Invalid ban target");return;}
            job->subject=*canonical;
        }
        if(!limits_.moderation->submit(std::move(job))){notify("100","Moderation busy");return;}
        notify("000","Moderation queued; awaiting database confirmation");
    }catch(const std::bad_alloc&){(void)sessions_.force_close(sender.lifecycle.id(),users::CloseCause::internal_error,now);}
}
void LoginHub::route_kick(Id id,const Message& message,users::TimePoint now) {
    // Only a plain public chat command is consumed; private messages never turn
    // into administrative commands. State/source and shared flood checks ran first.
    auto command=std::string_view(message.parameters[0]);
    admin::KickError result=admin::KickError::invalid_reason;
    if(message.parameters.size()==1&&command.size()>6){
        command.remove_prefix(6);const auto space=command.find(' ');const auto name=command.substr(0,space);
        const auto* target=sessions_.by_nickname(name);
        const auto reason=space==std::string_view::npos?std::string_view{}:command.substr(space+1);
        if(limits_.moderation&&target&&kick_core_.check(peers_.at(id)->lifecycle.id(),target->id(),now)==admin::KickError::none&&
            reason.size()<=admin::max_kick_reason_bytes&&text::valid_public_text(reason)){
            try{
                const auto actor=authenticated_session(id);
                if(actor){
                    auto job=std::make_shared<admin::LiveJob>();
                    job->action=admin::LiveAction::kick;job->actor_session=id;job->actor_account=actor->account_id.value();
                    job->actor_role=actor->role;job->target=target->id().value();job->reason=reason;
                    const bool queued=limits_.moderation->submit(std::move(job));
                    (void)enqueue(*peers_.at(id),localized_status(*StatusCode::parse(queued?"000":"100"),
                        queued?"Kick queued; awaiting audit":"Moderation busy","BMSG"));
                    return;
                }
            }catch(const std::bad_alloc&){(void)sessions_.force_close(peers_.at(id)->lifecycle.id(),users::CloseCause::internal_error,now);return;}
        }
        // No database: preserve the existing in-memory kick. With a database
        // an eligible kick must go through the durable intent path.
        if(limits_.moderation&&target&&kick_core_.check(peers_.at(id)->lifecycle.id(),target->id(),now)==admin::KickError::none&&
            reason.size()<=admin::max_kick_reason_bytes&&text::valid_public_text(reason)){
            result=admin::KickError::resources;
        }else{result=kick(id,target?target->id().value():0,reason,now);}
    }else{kick_increment(kick_statistics_.values[0]);kick_increment(kick_statistics_.values[2]);}
    auto& sender=*peers_.at(id);
    try {
        const auto code=result==admin::KickError::none?"000":result==admin::KickError::forbidden?"125":"100";
        const auto description=result==admin::KickError::none?"User kicked":result==admin::KickError::forbidden?"Kick denied":"Kick refused; use +kick <nickname> [reason]";
        (void)enqueue(sender,localized_status(*StatusCode::parse(code),description,"BMSG"));
    }catch(const std::bad_alloc&){(void)sessions_.force_close(sender.lifecycle.id(),users::CloseCause::internal_error,now);}
}
std::optional<users::ChatMute> LoginHub::chat_mute(Id id) const noexcept {
    const auto session=users::SessionId::from_value(id);const auto* model=session?sessions_.find(*session):nullptr;
    return model&&model->ready()?std::optional<users::ChatMute>{model->chat_mute()}:std::nullopt;
}
admin::MuteError LoginHub::mute(Id actor,Id target,admin::MuteScope scope,bool enabled,users::TimePoint now) {
    const auto result = mute_impl(actor, target, scope, enabled, now);
    if (logger_) {
        logger_->event_json(JsonCategory::admin, enabled ? "mute" : "unmute", {
            {"actor_connection_id", actor}, {"target_connection_id", target}, {"scope", admin::mute_scope_key(scope)},
            {"outcome", mute_outcomes[static_cast<std::size_t>(result)]},
        });
    }
    return result;
}
admin::MuteError LoginHub::mute_impl(Id actor, Id target, admin::MuteScope scope, bool enabled, users::TimePoint now) {
    using admin::MuteError;auto& stats=mute_statistics_.values;kick_increment(stats[0]);
    const auto source=users::SessionId::from_value(actor),destination=users::SessionId::from_value(target);
    const auto refused=[&](MuteError error){kick_increment(stats[3]);return error;};
    if(!source||!destination){return refused(MuteError::unavailable);}
    const auto checked=mute_core_.check(*source,*destination,scope,now);if(checked!=MuteError::none){return refused(checked);}
    bool committed=false;
    try{
        // Prepare notice before committing; post-commit failures never roll back
        // a mute or claim refusal. Existing output limits may close that peer.
        const auto description=scope==admin::MuteScope::public_chat?(enabled?"Public chat muted":"Public chat unmuted"):
            scope==admin::MuteScope::private_chat?(enabled?"Private chat muted":"Private chat unmuted"):(enabled?"Public and private chat muted":"Public and private chat unmuted");
        auto notice=localized_status(*StatusCode::parse("000"),description);
        const auto error=mute_core_.apply(*source,*destination,scope,enabled,now);
        if(error!=MuteError::none){return refused(error);}
        committed=true;kick_increment(stats[enabled?1:2]);
        if(!enqueue(*peers_.at(target),std::move(notice))){kick_increment(stats[5]);}
        return MuteError::none;
    }catch(const std::bad_alloc&){
        kick_increment(stats[committed?5:4]);return committed?MuteError::none:MuteError::resources;
    }
}
void LoginHub::route_mute(Id id,const Message& message,users::TimePoint now) {
    auto text=std::string_view(message.parameters[0]);const bool enabled=text.starts_with("+mute");
    const std::size_t prefix=enabled?6:8;auto result=admin::MuteError::invalid_scope;
    if(message.parameters.size()==1&&text.size()>prefix){
        text.remove_prefix(prefix);const auto space=text.find(' ');const auto name=text.substr(0,space);
        const auto scope=space==std::string_view::npos?std::optional<admin::MuteScope>{admin::MuteScope::all}:admin::parse_mute_scope(text.substr(space+1));
        if(!name.empty()&&scope){const auto* target=sessions_.by_nickname(name);result=mute(id,target?target->id().value():0,*scope,enabled,now);}
        else{kick_increment(mute_statistics_.values[0]);kick_increment(mute_statistics_.values[3]);}
    }else{kick_increment(mute_statistics_.values[0]);kick_increment(mute_statistics_.values[3]);}
    auto& sender=*peers_.at(id);
    try{
        const auto code=result==admin::MuteError::none?"000":result==admin::MuteError::forbidden?"125":"100";
        const auto description=result==admin::MuteError::none?(enabled?"User muted":"User unmuted"):
            result==admin::MuteError::forbidden?"Mute denied":"Mute refused; use +mute or +unmute <nickname> [public|private|all]";
        (void)enqueue(sender,localized_status(*StatusCode::parse(code),description,"BMSG"));
    }catch(const std::bad_alloc&){(void)sessions_.force_close(sender.lifecycle.id(),users::CloseCause::internal_error,now);}
}
bool LoginHub::addressed_to_bot(const Message& message) const noexcept {
    return bot_ && message.kind == Command::msg &&
        (message.type == MessageType::direct || message.type == MessageType::echo) &&
        message.target && Sid::parse(*message.target) == bot_->sid;
}

void LoginHub::route_hub_command(Id id, const Message& message, HubCommand command, users::TimePoint now) {
    switch (command) {
    case HubCommand::kick: route_kick(id, message, now); return;
    case HubCommand::mute: case HubCommand::unmute: route_mute(id, message, now); return;
    case HubCommand::ban: case HubCommand::tempban: case HubCommand::unban: route_ban(id, message, now); return;
    default: break;
    }
    auto& sender = *peers_.at(id);
    try {
        const auto notify = [&](std::string_view description) {
            (void)reply_to_command(sender, description);
        };
        auto input = std::string_view(message.parameters.front());
        const auto name = take_word(input);
        const bool has_arguments = input.find_first_not_of(' ') != std::string_view::npos;
        bool valid_flags = message.parameters.size() == 1;
        if (!valid_flags && addressed_to_bot(message) && message.source) {
            const auto checked = parse_msg_flags(std::span<const std::string>(message.parameters).subspan(1));
            if (const auto* flags = std::get_if<MsgFlags>(&checked)) {
                valid_flags = !flags->third_person.value_or(false) &&
                    (!flags->private_group || flags->private_group == Sid::parse(*message.source) ||
                     flags->private_group == bot_->sid);
            }
        }
        if (!valid_flags || input.find('\n') != std::string_view::npos ||
            ((command == HubCommand::webadmin || command == HubCommand::hublist) && input.size() > hublist::max_bulk_target_bytes + 64) ||
            (command != HubCommand::help && command != HubCommand::webadmin && command != HubCommand::hublist && has_arguments)) {
            notify(command == HubCommand::webadmin ? admin::webadmin_usage : "Use !help " + std::string(name));
            return;
        }
        const auto actor = authenticated_session(id);
        if (command == HubCommand::help) {
            if (has_arguments) {
                const auto first = input.find_first_not_of(' ');
                input = input.substr(first, input.find_last_not_of(' ') - first + 1);
            } else { input = {}; }
            const auto role = actor ? actor->role : accounts::Role::guest;
            notify(hub_help(input, role, limits_));
            return;
        }
        if (command == HubCommand::hubinfo) {
            const auto& profile = limits_.hub_profile;
            const auto stats = hublist_statistics(now);
            const auto text = message_field(profile, "Hub", profile.name) + '\n' + message_field(profile, "Description", profile.description) +
                '\n' + message_field(profile, "Topic", profile.topic) + '\n' +
                message_field(profile, "Software", "dc24h.eu " + std::string(dc24h::version)) + '\n' +
                message_field(profile, "Uptime", format_uptime(std::chrono::seconds(stats.uptime), profile)) + '\n' +
                message_field(profile, "Users", std::to_string(sessions_.statistics().online()) + " / " + std::to_string(stats.maximum_users)) + '\n' +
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

bool LoginHub::reply_to_command(Peer& peer, std::string_view text) {
    if (!peer.lifecycle.ready()) { return false; }
    text = limits_.hub_profile.message(text);
    if (!bot_) {
        const auto prepared = make_hub_message(text);
        const auto* frame = std::get_if<SharedHubMessageFrame>(&prepared);
        return frame && enqueue_shared(peer, *frame);
    }
    auto reply = bot_->private_message(peer.session.sid(), std::string(text));
    auto encoded = serialize_msg(reply);
    if (auto* wire = std::get_if<std::string>(&encoded)) {
        return enqueue_prepared(peer, reply, std::move(*wire), Completion::observe);
    }
    reply.parameters.front() = limits_.hub_profile.message("Hub command reply unavailable");
    (void)enqueue(peer, std::move(reply));
    return false;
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

void LoginHub::route_chat(Id id, const Message& message, chat::Attempt& attempt) {
    auto& sender=*peers_.at(id);
    try {
        const std::string command=std::string(1,static_cast<char>(message.type))+"MSG";
        const auto unavailable=[&] {
            (void)enqueue(sender,localized_status(*StatusCode::parse("140"),"Private message recipient unavailable",command));
        };
        auto prepared=message_router_.prepare(sender.lifecycle.id(),message);
        if (const auto* error=std::get_if<RoutingError>(&prepared)) {
            switch (*error) {
            case RoutingError::muted:
                kick_increment(mute_statistics_.values[message.type==MessageType::broadcast?6:7]);
                (void)enqueue(sender,localized_status(*StatusCode::parse("125"),message.type==MessageType::broadcast?"Public chat is muted":"Private chat is muted",command));break;
            case RoutingError::recipient_unavailable: unavailable();break;
            case RoutingError::text_limit:
                (void)enqueue(sender,localized_status(*StatusCode::parse("100"),"Chat text limit exceeded",command));break;
            case RoutingError::disabled:
                (void)enqueue(sender,localized_status(*StatusCode::parse("125"),"Chat operation is disabled",command));break;
            case RoutingError::unsupported_type: case RoutingError::private_broadcast: case RoutingError::unsupported_group:
                (void)enqueue(sender,localized_status(*StatusCode::parse("125"),"Command not implemented",command));break;
            case RoutingError::invalid_state: reject(sender,"244",command);break;
            case RoutingError::wrong_source: case RoutingError::invalid_message: reject(sender,"240",command);break;
            }
            return;
        }
        const auto& plan=std::get<RoutedMessage>(prepared);
        const auto result=message_router_.dispatch(plan,[&](users::SessionId recipient,const RoutedFrame& frame) {
            const auto found=peers_.find(recipient.value());
            if (found==peers_.end()) { return false; }
            try { return std::visit([&](const auto& packet) { return enqueue_shared(*found->second,packet); },frame); }
            catch (const std::bad_alloc&) {
                check_model(sessions_.force_close(recipient,users::CloseCause::internal_error,users::Clock::now()));
                return false;
            }
        });
        if (const auto* error=std::get_if<chat::Error>(&result)) {
            if (*error==chat::Error::recipient_unavailable) { unavailable(); }
            else if(*error==chat::Error::muted){
                kick_increment(mute_statistics_.values[message.type==MessageType::broadcast?6:7]);
                (void)enqueue(sender,localized_status(*StatusCode::parse("125"),"Chat is muted",command));
            }else {
                attempt.outcome(chat::Event::internal_error);
                check_model(sessions_.force_close(sender.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
            }
        } else {
            const auto& report = std::get<chat::DispatchReport>(result);
            attempt.dispatched(message.type == MessageType::broadcast, report.queued, report.unavailable, report.refused);
        }
    } catch (const std::bad_alloc&) {
        attempt.outcome(chat::Event::internal_error);
        // Preparation/diagnostic failure cannot publish content. Queue failures
        // are caught per recipient above; never retry a partially routed plan.
        check_model(sessions_.force_close(sender.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
    }
}
std::variant<chat::DispatchReport, HubMessageError> LoginHub::send_hub_message(
        std::string_view text, std::optional<users::SessionId> target) {
    auto prepared = hub_messages_.prepare(text, target);
    if (const auto* error = std::get_if<HubMessageError>(&prepared)) { return *error; }
    return hub_messages_.dispatch(std::get<HubDelivery>(prepared), [&](users::SessionId recipient, const SharedHubMessageFrame& frame) {
        const auto found = peers_.find(recipient.value());
        if (found == peers_.end()) { return false; }
        try { return enqueue_shared(*found->second, frame); }
        catch (const std::bad_alloc&) {
            check_model(sessions_.force_close(recipient,users::CloseCause::internal_error,users::Clock::now()));
            return false;
        }
    });
}
void LoginHub::route_status(Id id, const Message& message) {
    auto& sender = *peers_.at(id);
    try {
        auto prepared = status_router_.prepare(sender.lifecycle.id(), message);
        if (const auto* error = std::get_if<StatusRoutingError>(&prepared)) {
            if (*error == StatusRoutingError::recipient_unavailable) {
                (void)enqueue(sender, localized_status(*StatusCode::parse("140"), "Status recipient unavailable"));
            } else if (*error == StatusRoutingError::wrong_source) { reject(sender, "240"); }
            else if (*error == StatusRoutingError::invalid_state) { reject(sender, "244"); }
            else { reject(sender, "240"); }
            return;
        }
        const auto& delivery = std::get<StatusDelivery>(prepared);
        if (message.type == MessageType::direct || message.type == MessageType::echo) {
            transfers::peer_report(transfer_statistics_, delivery.frame()->code().error());
        }
        const auto result = status_router_.dispatch(delivery, [&](users::SessionId recipient, const SharedStatusFrame& frame) {
            const auto found = peers_.find(recipient.value());
            if (found == peers_.end()) { return false; }
            try { return enqueue_shared(*found->second, frame); }
            catch (const std::bad_alloc&) {
                check_model(sessions_.force_close(recipient,users::CloseCause::internal_error,users::Clock::now()));
                return false;
            }
        });
        if (std::holds_alternative<StatusRoutingError>(result)) {
            check_model(sessions_.force_close(sender.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
        }
    } catch (const std::bad_alloc&) {
        check_model(sessions_.force_close(sender.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
    }
}

std::string_view LoginHub::output(Id id) const {
    const auto& peer = *peers_.at(id);
    return peer.output.empty() ? std::string_view{} : peer.output.front().wire().substr(peer.offset);
}
bool LoginHub::consume(Id id, std::size_t bytes) {
    auto& peer = *peers_.at(id);
    if (peer.output.empty() || bytes == 0 || bytes > peer.output.front().wire().size() - peer.offset) {
        throw std::logic_error("Invalid transport send completion");
    }
    peer.offset += bytes;
    if (peer.offset != peer.output.front().wire().size()) { return false; }
    auto frame = std::move(peer.output.front());
    peer.output.pop_front();
    peer.offset = 0;
    peer.queued -= frame.wire().size();
    queued_ -= frame.wire().size();
    if (logger_ && logger_->connection_json_enabled()) {
        log_frame(*logger_, "adc_sent", id, peer.lifecycle.transport(), frame.message(), frame.wire().size());
    }
    if (peer.lifecycle.closing()) { return false; }
    ClientSessionResult observed;
    try { observed = peer.session.observe(Direction::to_client, frame.message()); }
    catch (const std::bad_alloc&) {
        if (frame.message().kind != Command::sta) { throw; }
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now())); return false;
    }
    if (observed) {
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now())); return false;
    }
    if (frame.completion == Completion::support) {
        if (const auto error = peer.session.prepare_sid()) { reject(peer, sid_status_code(*error)); return false; }
        if (!enqueue(peer, *peer.session.sid_reply())) { return false; }
        const auto& support = peer.session.support();
        const auto& local = support.local_features();
        if (limits_.hublist && limits_.hublist->pings() && support.peer_supports("PING") &&
            std::binary_search(local.begin(), local.end(), "PING")) {
            peer.hub_info_sent = enqueue(peer, hublist_information(limits_.hub_profile, *limits_.hublist, hublist_statistics()));
        }
    } else if (frame.completion == Completion::authentication) {
        if (!peer.authentication.sent()) {
            check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
        }
    } else if (frame.completion == Completion::welcome) {
        if (user_login_.complete_welcome(peer.lifecycle.id(), peer.session, users::Clock::now(), peer.verified_account, peer.authentication_role)) {
            check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
            return false;
        }
        if (const auto auth = peer.lifecycle.authentication()) {
            peer.search_permissions = {security::allows(auth->role,security::Permission::search_queries,limits_.roles),
                                       security::allows(auth->role,security::Permission::search_results,limits_.roles)};
            peer.transfer_permissions = {security::allows(auth->role,security::Permission::initiate_transfers,limits_.roles),
                                         security::allows(auth->role,security::Permission::receive_transfers,limits_.roles)};
        }
        peer.verified_account.reset();
        if (limits_.hub_profile.send_user_info()) {
            // Deliver the optional notice on a best-effort basis after readiness.
            try { send_user_info(peer); }
            catch (const std::bad_alloc&) {}
        }
        return true;
    }
    return false;
}
void LoginHub::disconnect(Id id, bool announce, users::CloseCause cause, users::TimePoint now) {
    const auto found = peers_.find(id);
    if (found == peers_.end()) { return; }
    auto& peer = *found->second;
    const auto result = user_disconnect_.begin(peer.lifecycle.id(),cause,now);
    const auto* departure = std::get_if<Departure>(&result);
    if (!departure) { throw std::logic_error("User disconnect lifecycle rejected"); }
    (void)search_.forget_searches(peer.lifecycle.id());
    // Reclaim all source resources before any allocating public notification.
    // This also releases global queue capacity for the surviving peers' QUI.
    queued_ -= peer.queued;
    peer.session.disconnect();
    peers_.erase(found); // Drop protocol/output references before deleting the model.
    if (user_disconnect_.release(departure->id)) { throw std::logic_error("User disconnect cleanup failed"); }
    if (announce && departure->first) { announce_departure(*departure); }
}
void LoginHub::announce_departure(const Departure& departure) {
    const auto fail_recipient = [this](Peer& peer) {
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
    };
    std::optional<Message> notice;
    if (departure.public_sid) {
        try { notice.emplace(make_quit(*departure.public_sid)); }
        catch (const std::bad_alloc&) {
            // A client that cannot learn this departure must not keep using a
            // stale list. Do not allocate another frame under memory pressure.
            for (auto& [id,peer] : peers_) {
                (void)id;
                if (public_member(peer->lifecycle)) { fail_recipient(*peer); }
            }
            return;
        }
    } else if (!departure.invalid_public_sid) { return; } // Anonymous connection.
    for (auto& [id,peer] : peers_) {
        (void)id;
        if (!public_member(peer->lifecycle)) { continue; }
        if (!notice) { fail_recipient(*peer); continue; }
        try { (void)enqueue(*peer,*notice); }
        catch (const std::bad_alloc&) { fail_recipient(*peer); }
    }
}
bool LoginHub::closing(Id id) const { return session_model(id).closing(); }
bool LoginHub::must_close(Id id) const {
    const auto& peer = *peers_.at(id);
    return peer.lifecycle.immediate() || (peer.lifecycle.closing() && peer.output.empty());
}
bool LoginHub::ready(Id id) const { return session_model(id).ready(); }
bool LoginHub::overloaded(Id id) const { return session_model(id).terminal_cause() == users::CloseCause::output_limit; }
bool LoginHub::peer_fatal(Id id) const { return session_model(id).terminal_cause() == users::CloseCause::peer_status; }
const users::Session& LoginHub::session_model(Id id) const {
    const auto key=users::SessionId::from_value(id);
    const auto* model=key ? sessions_.find(*key) : nullptr;
    if (!model) { throw std::out_of_range("Missing session"); }
    return *model;
}
std::optional<users::Snapshot> LoginHub::snapshot(Id id) const {
    const auto key=users::SessionId::from_value(id);
    return key ? sessions_.snapshot(*key) : std::nullopt;
}
LoginHub::ConnectionDiagnostic LoginHub::connection_diagnostic(Id id) const noexcept {
    const auto found = peers_.find(id);
    if (found == peers_.end()) { return {}; }
    const auto& peer = *found->second;
    ConnectionDiagnostic result{peer.session.sid(), {}, {}, {}, {}, peer.rejection_status};
    if (const auto& info = peer.session.info()) {
        result.nickname = info->field("NI").value_or("");
        result.client = info->field("AP").value_or("");
        result.client_version = info->field("VE").value_or("");
        if (peer.lifecycle.was_ready()) { result.role = accounts::role_key(info->authenticated_role()); }
    }
    return result;
}
ConnectionState LoginHub::state(Id id) const { return peers_.at(id)->session.state(); }
} // namespace dc24h::adc
