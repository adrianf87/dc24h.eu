#include "internal.hpp"

namespace dc24h::configuration::detail {

namespace {
constexpr std::size_t max_welcome_line_bytes = 8192;
constexpr std::string_view role_limit_prefix = "max_users_";

bool hublist_section(std::string_view section) noexcept {
    return section == "hublist" || section == "hublist.identity" || section == "hublist.publish" ||
        section == "hublist.entries";
}
} // namespace

Settings parse_file_data(const fs::path& path, const std::string& data, bool hublist_only) {
    Settings settings;
    const auto directory = path.parent_path();
    settings.source_file = path_text_utf8(path);
    settings.hub_language_directory = path_text_utf8(directory / "language");
#ifdef _WIN32
    settings.database.socket.clear();
    settings.database.host = "127.0.0.1";
#endif
    std::istringstream input(data);
    std::string section;
    std::unordered_set<std::string> singletons;
    bool numbered_hublist_entries = false;
    ListenerList plain, tls;
    std::string line;
    std::size_t line_number = 0;
    while (std::getline(input, line)) {
        ++line_number;
        if (line.size() > max_ini_line_bytes) {
            // A maximum-size welcome also needs room for its key, whitespace
            // and CR. Other physical lines retain their existing bound.
            const auto equal = line.find('=');
            if (line.size() > max_welcome_line_bytes || section != "chat" || equal == std::string::npos ||
                trim(std::string_view(line).substr(0, equal)) != "welcome_message") {
                throw std::invalid_argument("Invalid configuration line " + std::to_string(line_number));
            }
        }
        if (!line.empty() && line.back() == '\r' && !input.eof()) { line.pop_back(); }
        if (line.find('\r') != std::string::npos) {
            throw std::invalid_argument("Invalid configuration line " + std::to_string(line_number));
        }
        if (line_number == 1 && line.starts_with("\xEF\xBB\xBF")) { line.erase(0, 3); }
        const auto content = trim(line);
        if (content.empty() || content.front() == '#' || content.front() == ';') { continue; }
        if (content.front() == '[') {
            if (content.back() != ']' || content.size() < 3) {
                throw std::invalid_argument("Invalid section at line " + std::to_string(line_number));
            }
            section = trim(std::string_view(content).substr(1, content.size() - 2));
            if (hublist_section(section)) { continue; }
            if (hublist_only) { throw std::invalid_argument("Unexpected section in hublist settings"); }
            if (section != "hub" && section != "network" && section != "tls" && section != "logging" && section != "general" && section != "security" && section != "database" && section != "api" && section != "users" && section != "chat" && section != "search" && section != "transfers" && section != "authentication" && section != "roles") {
                throw std::invalid_argument("Unknown configuration section at line " + std::to_string(line_number));
            }
            continue;
        }
        const auto equal = content.find('=');
        if (equal == std::string::npos || section.empty()) {
            throw std::invalid_argument("Expected section and key=value at line " + std::to_string(line_number));
        }
        const auto key = trim(std::string_view(content).substr(0, equal));
        const auto value = trim(std::string_view(content).substr(equal + 1));
        if (!(section == "network" && (key == "listen" || key == "adcs_listen")) &&
            !singletons.insert(section + "." + key).second) {
            throw std::invalid_argument("Duplicate configuration key at line " + std::to_string(line_number));
        }
        try {
            const auto kind = section == "chat" && key == "welcome_message" ?
                text::ConfigurationText::message : text::ConfigurationText::technical;
            if (!text::valid_configuration_text(value, kind)) {
                throw std::invalid_argument("Invalid formatting characters in configuration value");
            }
            if (section == "hublist" && key == "settings_file" && !hublist_only) {
                settings.hublist_file = resolve_file_path(value, directory);
            } else if (hublist_section(section)) {
                numbered_hublist_entries |= section == "hublist.entries";
                hublist::apply_setting(settings.hublist, section, key, value);
            } else if (section == "hub" && key == "name") {
                settings.hub_profile.name = value;
            } else if (section == "hub" && key == "description") {
                settings.hub_profile.description = value;
            } else if (section == "hub" && key == "topic") {
                settings.hub_profile.topic = value;
            } else if (section == "hub" && key == "failover_addresses") {
                settings.hub_profile.failover_addresses = hublist::FailoverAddresses::parse(value);
            } else if (section == "hub" && key == "bot_nickname") {
                settings.hub_profile.bot_nickname = value;
            } else if (section == "hub" && key == "bot_description") {
                settings.hub_profile.bot_description = value;
            } else if (section == "hub" && key == hub::send_user_info_key) {
                settings.hub_profile.default_send_user_info = send_user_info_value(value);
            } else if (section == "hub" && key == "name_file") {
                settings.hub_name_file = resolve_file_path(value, directory);
            } else if (section == "hub" && key == "profile_file") {
                settings.hub_profile_file = resolve_file_path(value, directory);
            } else if (section == "hub" && key == "language_directory") {
                settings.hub_language_directory = resolve_path(value, directory);
            } else if (section == "network" && key == "listen") {
                plain.add(settings, settings.network.listeners, value);
            } else if (section == "network" && key == "adcs_listen") {
                tls.add(settings, settings.network.tls_listeners, value);
            } else if (section == "network" && key == "max_connections") {
                settings.network.max_connections = positive_number(value, 65535);
            } else if (section == "network" && key == "output_per_client_bytes") {
                settings.network.output_per_client_bytes = positive_number(value, adc::maximum_client_output_bytes);
            } else if (section == "network" && key == "idle_timeout") {
                settings.network.idle_timeout = idle_timeout(value);
            } else if (section == "users" && key == "max_sessions") {
                settings.network.users.max_sessions = positive_number(value, 65535);
            } else if (section == "users" && (key == "max_users" || key.starts_with(role_limit_prefix))) {
                const auto setting = users::user_capacity_key(key);
                if (!setting) { throw std::invalid_argument("Invalid user limit key"); }
                const auto maximum = setting->parse(value);
                if (setting->rank) { settings.network.users.max_users_by_rank[*setting->rank] = maximum; }
                else { settings.network.users.max_users = maximum; }
            } else if (section == "users" && (key.starts_with("min_share") || key.starts_with("max_share"))) {
                const auto setting = users::share_setting(key);
                if (!setting) { throw std::invalid_argument("Invalid share limit key"); }
                setting->set(settings.hub_profile.share_limits, users::parse_share_size(value));
            } else if (section == "chat" && key == "max_messages_per_second") {
                settings.network.chat.flood.messages_per_second = positive_number(value, chat::max_message_rate);
            } else if (section == "chat" && key == "message_burst") {
                settings.network.chat.flood.message_burst = positive_number(value, chat::max_message_rate);
            } else if (section == "chat" && key == "max_bytes_per_second") {
                settings.network.chat.flood.bytes_per_second = positive_number(value, chat::max_byte_rate);
            } else if (section == "chat" && key == "byte_burst") {
                settings.network.chat.flood.byte_burst = positive_number(value, chat::max_byte_rate);
            } else if (section == "chat" && key == "max_text_bytes") {
                settings.network.chat.policy.max_text_bytes = positive_number(value, text::max_chat_text_bytes);
            } else if (section == "chat" && key == "public_enabled") {
                settings.network.chat.policy.public_enabled = connection_logging(value);
            } else if (section == "chat" && key == "private_enabled") {
                settings.network.chat.policy.private_enabled = connection_logging(value);
            } else if (section == "chat" && key == "actions_enabled") {
                settings.network.chat.policy.actions_enabled = connection_logging(value);
            } else if (section == "chat" && key == "guest_slow_mode") {
                const auto mode = std::ranges::find(chat::slow_mode_names, value);
                if (mode == chat::slow_mode_names.end()) { throw std::invalid_argument("Invalid guest slow mode"); }
                settings.network.chat.policy.guest_slow_mode = static_cast<chat::SlowMode>(mode - chat::slow_mode_names.begin());
            } else if (section == "chat" && key == "guest_slow_mode_seconds") {
                settings.network.chat.policy.guest_slow_mode_interval =
                    std::chrono::seconds(positive_number(value, chat::max_slow_mode_seconds));
            } else if (section == "chat" && key == "welcome_enabled") {
                settings.network.chat.welcome_enabled = connection_logging(value);
            } else if (section == "chat" && key == "welcome_message") {
                // Resolve the stock greeting template, including older installed defaults.
                settings.network.chat.welcome_message =
                    (value == "Welcome to dc24h.eu. Guest access is enabled." ||
                     value == "Welcome to dc24h.eu. Version: <version>." ||
                     value == "Welcome <user-login> to <version>." ||
                     value == "Welcome <user-login> to dc24h.eu Version: <version>." ||
                     value == "Welcome <user-login> to dc24h.eu Version: " + std::string(dc24h::version) + "." ||
                     value == "Welcome to dc24h.eu. Version: " + std::string(dc24h::version) + ".")
                    ? std::string(chat::default_welcome_message) : value;
            } else if (section == "chat" && key == "motd_file") {
                settings.motd_file = resolve_file_path(value, directory);
                settings.network.chat.motd = read_motd(settings.motd_file);
            } else if (section == "transfers" && key == "allowed_protocols") {
                settings.network.transfers.allowed_protocols = transfers::ProtocolPolicy::parse(value);
            } else if (section == "transfers" && key == "ctm_enabled") {
                settings.network.transfers.ctm_enabled = transfer_switch(value);
            } else if (section == "transfers" && key == "rcm_enabled") {
                settings.network.transfers.rcm_enabled = transfer_switch(value);
            } else if (section == "transfers" && key == "guest_initiate") {
                settings.network.transfers.guests.initiate = transfer_switch(value);
            } else if (section == "transfers" && key == "guest_receive") {
                settings.network.transfers.guests.receive = transfer_switch(value);
            } else if (section == "transfers" && key == "request_rate") {
                settings.network.transfers.flood.requests.rate = positive_number(value, transfers::max_request_rate);
            } else if (section == "transfers" && key == "request_burst") {
                settings.network.transfers.flood.requests.burst = positive_number(value, transfers::max_request_rate);
            } else if (section == "transfers" && key == "request_byte_rate") {
                settings.network.transfers.flood.requests.byte_rate = positive_number(value, transfers::max_transfer_byte_rate);
            } else if (section == "transfers" && key == "request_byte_burst") {
                settings.network.transfers.flood.requests.byte_burst = positive_number(value, transfers::max_transfer_byte_rate);
            } else if (section == "transfers" && key == "incoming_rate") {
                settings.network.transfers.flood.incoming.rate = positive_number(value, transfers::max_request_rate);
            } else if (section == "transfers" && key == "incoming_burst") {
                settings.network.transfers.flood.incoming.burst = positive_number(value, transfers::max_request_rate);
            } else if (section == "transfers" && key == "incoming_byte_rate") {
                settings.network.transfers.flood.incoming.byte_rate = positive_number(value, transfers::max_transfer_byte_rate);
            } else if (section == "transfers" && key == "incoming_byte_burst") {
                settings.network.transfers.flood.incoming.byte_burst = positive_number(value, transfers::max_transfer_byte_rate);
            } else if (section == "search" && key == "queries_enabled") {
                settings.network.search.queries_enabled = connection_logging(value);
            } else if (section == "search" && key == "results_enabled") {
                settings.network.search.results_enabled = connection_logging(value);
            } else if (section == "search" && key == "guest_queries") {
                settings.network.search.guests.queries = connection_logging(value);
            } else if (section == "search" && key == "guest_results") {
                settings.network.search.guests.results = connection_logging(value);
            } else if (section == "search" && key == "require_result_token") {
                settings.network.search.require_result_token = connection_logging(value);
            } else if (section == "search" && key == "max_active_searches") {
                settings.network.search.tokens.total = positive_number(value, 65535);
            } else if (section == "search" && key == "max_active_per_user") {
                settings.network.search.tokens.per_owner = positive_number(value, 64);
            } else if (section == "search" && key == "search_lifetime_seconds") {
                settings.network.search.tokens.lifetime = std::chrono::seconds(positive_number(value, 3600));
            } else if (section == "search" && key == "query_rate") {
                settings.network.search.queries.rate = positive_number(value, search::max_operation_rate);
            } else if (section == "search" && key == "query_burst") {
                settings.network.search.queries.burst = positive_number(value, search::max_operation_rate);
            } else if (section == "search" && key == "query_byte_rate") {
                settings.network.search.queries.byte_rate = positive_number(value, search::max_security_byte_rate);
            } else if (section == "search" && key == "query_byte_burst") {
                settings.network.search.queries.byte_burst = positive_number(value, search::max_security_byte_rate);
            } else if (section == "search" && key == "result_rate") {
                settings.network.search.results.rate = positive_number(value, search::max_operation_rate);
            } else if (section == "search" && key == "result_burst") {
                settings.network.search.results.burst = positive_number(value, search::max_operation_rate);
            } else if (section == "search" && key == "result_byte_rate") {
                settings.network.search.results.byte_rate = positive_number(value, search::max_security_byte_rate);
            } else if (section == "search" && key == "result_byte_burst") {
                settings.network.search.results.byte_burst = positive_number(value, search::max_security_byte_rate);
            } else if (section == "security") {
                read_security_setting(settings.network.security, key, value);
            } else if (section == "tls" && key == "certificate") {
                settings.network.tls_certificate = resolve_file_path(value, directory);
            } else if (section == "tls" && key == "private_key") {
                settings.network.tls_private_key = resolve_file_path(value, directory);
            } else if (section == "logging" && key == "level") {
                settings.logging.level = level(value);
            } else if (section == "logging" && key == "file") {
                settings.logging.file_path = value == "stderr" ? "" : resolve_file_path(value, directory);
            } else if (section == "logging" && key == "connection_json_file") {
                settings.logging.connection_json_path = resolve_file_path(value, directory);
            } else if (section == "logging" && key == "chat") {
                settings.logging.chat = connection_logging(value);
            } else if (section == "logging" && key == "connections") {
                settings.logging.connections = connection_logging(value);
            } else if (section == "api" && key == "enabled") {
                settings.api.enabled = connection_logging(value);
            } else if (section == "api" && key == "socket") {
                settings.api.socket_path = resolve_file_path(value, directory);
            } else if (section == "api" && key == "token_file") {
                settings.api.token_file = resolve_file_path(value, directory);
            } else if (section == "api" && key == "max_connections") {
                settings.api.max_connections = positive_number(value, 128);
            } else if (section == "api" && key == "request_timeout") {
                settings.api.request_timeout = positive_number(value, 30);
            } else if (section == "authentication" && key == "enabled") {
                settings.authentication.enabled = connection_logging(value);
            } else if (section == "authentication" && key == "key_file") {
                settings.authentication.key_file = resolve_file_path(value, directory);
            } else if (section == "authentication" && key == "max_accounts") {
                settings.authentication.max_accounts = positive_number(value,4096);
            } else if (section == "authentication" && key == "attempts_per_ip") {
                settings.network.authentication_limits.attempts_per_ip = positive_number(value,100000);
            } else if (section == "authentication" && key == "attempts_per_account") {
                settings.network.authentication_limits.attempts_per_account = positive_number(value,100000);
            } else if (section == "authentication" && key == "attempts_per_second") {
                settings.network.authentication_limits.attempts_per_second = positive_number(value,100000);
            } else if (section == "authentication" && key == "attempt_window_seconds") {
                settings.network.authentication_limits.window = std::chrono::seconds(positive_number(value,3600));
            } else if (section == "authentication" && key == "max_tracked_attempt_ips") {
                settings.network.authentication_limits.max_tracked_ips = positive_number(value,65536);
            } else if (section == "authentication" && key == "max_tracked_attempt_accounts") {
                settings.network.authentication_limits.max_tracked_accounts = positive_number(value,65536);
            } else if (section == "authentication" && key == "require_tls") {
                settings.authentication.require_tls = connection_logging(value);
            } else if (section == "database" && key == "enabled") {
                settings.database.enabled = connection_logging(value);
            } else if (section == "database" && key == "socket") {
                settings.database.socket = value.empty() ? "" : resolve_file_path(value, directory);
            } else if (section == "database" && key == "host") {
                settings.database.host = value;
            } else if (section == "database" && key == "port") {
                settings.database.port = positive_number(value, 65535);
            } else if (section == "database" && key == "name") {
                settings.database.name = value;
            } else if (section == "database" && key == "user") {
                settings.database.user = value;
            } else if (section == "database" && key == "password_file") {
                settings.database.password_file = resolve_file_path(value, directory);
            } else if (section == "database" && key == "timeout") {
                settings.database.timeout = positive_number(value, 60);
            } else if (section == "database" && key == "connect_timeout") {
                settings.database.connect_timeout = positive_number(value, 60);
            } else if (section == "database" && key == "read_timeout") {
                settings.database.read_timeout = positive_number(value, 60);
            } else if (section == "database" && key == "write_timeout") {
                settings.database.write_timeout = positive_number(value, 60);
            } else if (section == "roles" && key == "vip_permissions") {
                settings.network.roles=security::parse_vip_permissions(value);
            } else if (section == "general" && key == "language") {
                settings.logging.language = i18n::parse_language(value);
            } else { throw std::invalid_argument("Unknown configuration key"); }
        } catch (const std::invalid_argument&) {
            throw std::invalid_argument("Invalid or unknown configuration key/value at line " + std::to_string(line_number));
        }
    }
    if (numbered_hublist_entries && singletons.contains("hublist.targets")) {
        throw std::invalid_argument("Choose one hublist registration format");
    }
    return settings; // Cross-field validation follows CLI overrides.
}

std::string read_motd(const std::string& filename) {
    const auto data = read_file(filename, true);
    std::string message;
    message.reserve(data.size());
    for (std::size_t i = data.starts_with("\xEF\xBB\xBF") ? 3 : 0; i < data.size(); ++i) {
        if (data[i] == '\r' && i + 1 < data.size() && data[i + 1] == '\n') { continue; }
        message.push_back(data[i]);
    }
    chat::validate_welcome(message, false);
    return message;
}

#ifndef _WIN32
LoadedIni load_ini(const std::string& filename, bool hublist_only) {
    file_path_text(filename);
    const fs::path supplied(filename);
    const auto parent = supplied.has_parent_path() ? supplied.parent_path() : fs::path(".");
    const storage::FileDescriptor directory(::open(parent.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
    if (!directory) { throw std::invalid_argument("Cannot resolve configuration file path"); }
    const auto path = resolved_ini_path(filename);
    file_path_text(path.string());
    struct stat anchored{};
    const auto directory_matches = [&] {
        struct stat named{};
        return ::stat(path.parent_path().c_str(), &named) == 0 && storage::identity(anchored) == storage::identity(named);
    };
    if (::fstat(directory.get(), &anchored) != 0 || !directory_matches()) {
        throw std::invalid_argument("Configuration path changed while reading");
    }
    const auto leaf = path.filename();
    const storage::FileDescriptor file(::openat(directory.get(), leaf.c_str(),
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY));
    if (!file) { throw std::invalid_argument("Cannot open configuration file (regular file required, no symlink)"); }
    struct stat opened{}, named{};
    if (::fstat(file.get(), &opened) != 0 || !S_ISREG(opened.st_mode)) {
        throw std::invalid_argument("Configuration must be a regular file of at most 64 KiB");
    }
    auto file_bytes = read_fd(file.get());
    auto settings = parse_file_data(path, file_bytes, hublist_only);
    if (!directory_matches() || ::fstatat(directory.get(), leaf.c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0 ||
        !unchanged(opened, named)) {
        throw std::invalid_argument("Configuration path changed while reading");
    }
    settings.source_identity = storage::identity(opened);
    return {std::move(settings), std::move(file_bytes)};
}
#endif

} // namespace dc24h::configuration::detail
