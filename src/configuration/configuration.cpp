#include "dc24h/configuration/configuration.hpp"
#include "dc24h/text/configuration_text.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <ranges>
#include <cerrno>
#include <charconv>
#include <climits>
#include <filesystem>
#include <initializer_list>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>

namespace dc24h::configuration {
namespace {
namespace fs = std::filesystem;
constexpr std::size_t max_file_bytes = 65536;
constexpr std::size_t max_line_bytes = 4096;
constexpr std::size_t max_welcome_line_bytes = 8192;
constexpr std::string_view role_limit_prefix = "max_users_";

bool unchanged(const struct stat& a, const struct stat& b) noexcept;

std::string trim(std::string_view value) {
    // INI whitespace is deliberately ASCII and independent of the process locale.
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) { value.remove_prefix(1); }
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) { value.remove_suffix(1); }
    return std::string(value);
}

unsigned int bounded_number(std::string_view value, unsigned int minimum, unsigned int maximum) {
    unsigned int parsed{};
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), parsed);
    if (error != std::errc{} || end != value.data() + value.size() || parsed < minimum || parsed > maximum) {
        throw std::invalid_argument("Invalid numeric configuration value");
    }
    return parsed;
}

unsigned int positive_number(std::string_view value, unsigned int maximum) {
    return bounded_number(value, 1, maximum);
}

std::chrono::seconds idle_timeout(std::string_view value) {
    if (value == "0") { return std::chrono::seconds::zero(); }
    return std::chrono::seconds(positive_number(value, static_cast<unsigned int>(network::max_idle_timeout.count())));
}

logging::Level level(std::string_view value) {
    if (value == "info") { return logging::Level::info; }
    if (value == "warning") { return logging::Level::warning; }
    if (value == "error") { return logging::Level::error; }
    if (value == "off") { return logging::Level::off; }
    throw std::invalid_argument("Log level must be info, warning, error or off");
}

bool connection_logging(std::string_view value) {
    if (value == "on") { return true; }
    if (value == "off") { return false; }
    throw std::invalid_argument("Connection logging must be on or off");
}
void read_security_setting(security::Limits& limits, std::string_view key, std::string_view value) {
    constexpr auto rate_max = security::max_operation_rate;
    constexpr auto work_max = security::max_work_rate;
    struct NumberSetting { std::string_view name; std::uint32_t& field; unsigned int max; unsigned int min{1}; };
    const NumberSetting numbers[]{
        {"max_accepts_per_minute", limits.max_accepts_per_minute, rate_max},
        {"max_frames_per_second", limits.max_frames_per_second, rate_max},
        {"max_invalid_frames", limits.max_invalid_frames, 65535},
        {"max_login_frames", limits.max_login_frames, 65535},
        {"max_identity_checks_per_minute", limits.max_identity_checks_per_minute, rate_max},
        {"max_identity_checks_per_second", limits.max_identity_checks_per_second, rate_max},
        {"accept_attempts_per_second", limits.accept_attempts.rate, rate_max},
        {"accept_attempt_burst", limits.accept_attempts.burst, rate_max},
        {"tls_starts_per_second", limits.tls_starts.rate, rate_max},
        {"tls_start_burst", limits.tls_starts.burst, rate_max},
        {"input_bytes_per_second", limits.input_per_connection.rate, work_max},
        {"input_byte_burst", limits.input_per_connection.burst, work_max, security::min_input_burst},
        {"ip_input_bytes_per_second", limits.input_per_ip.rate, work_max},
        {"ip_input_byte_burst", limits.input_per_ip.burst, work_max, security::min_input_burst},
        {"parser_work_per_second", limits.parser_work.rate, work_max},
        {"parser_work_burst", limits.parser_work.burst, work_max, security::parser_work_units(security::min_input_burst - 1)},
        {"ipv6_64_admissions_per_minute", limits.ipv6_64.admissions.rate, rate_max},
        {"ipv6_64_admission_burst", limits.ipv6_64.admissions.burst, rate_max},
        {"ipv6_48_admissions_per_minute", limits.ipv6_48.admissions.rate, rate_max},
        {"ipv6_48_admission_burst", limits.ipv6_48.admissions.burst, rate_max},
    };
    for (const auto& option : numbers) {
        if (option.name == key) { option.field = bounded_number(value, option.min, option.max); return; }
    }
    const std::pair<std::string_view, std::size_t*> slots[]{
        {"max_connections_per_ip", &limits.max_connections_per_ip},
        {"max_pending_logins", &limits.max_pending_logins},
        {"max_pending_per_ip", &limits.max_pending_per_ip},
        {"max_tls_handshakes", &limits.max_tls_handshakes},
        {"max_tls_handshakes_per_ip", &limits.max_tls_handshakes_per_ip},
        {"ipv6_64_max_connections", &limits.ipv6_64.connections},
        {"ipv6_64_max_pending", &limits.ipv6_64.pending},
        {"ipv6_48_max_connections", &limits.ipv6_48.connections},
        {"ipv6_48_max_pending", &limits.ipv6_48.pending},
    };
    for (const auto& [name, field] : slots) {
        if (name == key) { *field = positive_number(value, 65535); return; }
    }
    const std::pair<std::string_view, std::optional<std::uint32_t>*> bursts[]{
        {"accept_burst_per_ip", &limits.accept_burst_per_ip},
        {"frame_burst", &limits.frame_burst},
        {"identity_burst_per_ip", &limits.identity_burst_per_ip},
        {"identity_burst", &limits.identity_burst},
    };
    for (const auto& [name, field] : bursts) {
        if (name == key) { *field = positive_number(value, rate_max); return; }
    }
    const std::pair<std::string_view, std::chrono::seconds*> deadlines[]{
        {"tls_handshake_timeout", &limits.tls_handshake_timeout},
        {"partial_frame_timeout", &limits.partial_frame_timeout},
        {"discard_timeout", &limits.discard_timeout},
        {"login_timeout", &limits.login_timeout},
        {"output_timeout", &limits.output_timeout},
        {"close_timeout", &limits.close_timeout},
    };
    for (const auto& [name, field] : deadlines) {
        if (name == key) { *field = std::chrono::seconds(positive_number(value, 3600)); return; }
    }
    if (key == "max_login_bytes") { limits.max_login_bytes = positive_number(value, 16777216); return; }
    if (key == "ipv6_48_enabled" && (value == "on" || value == "off")) {
        limits.limit_ipv6_48 = value == "on";
        return;
    }
    throw std::invalid_argument("Invalid or unknown security setting");
}

bool transfer_switch(std::string_view value) {
    if (value == "on") { return true; }
    if (value == "off") { return false; }
    throw std::invalid_argument("Transfer switches must be on or off");
}

bool send_user_info_value(std::string_view value) {
    if (const auto enabled = hub::parse_send_user_info(value)) { return *enabled; }
    throw std::invalid_argument("send_user_info must be 0 or 1");
}

void path_text(std::string_view value) {
    if (value.empty()) { throw std::invalid_argument("Empty configuration path"); }
    if (value.size() >= PATH_MAX) { throw std::invalid_argument("Configuration path is too long"); }
    if (!text::valid_configuration_text(value, text::ConfigurationText::path)) {
        throw std::invalid_argument("Configuration path contains invalid UTF-8 or formatting characters");
    }
}

void file_path_text(std::string_view value) {
    path_text(value);
    const fs::path path(value);
    const auto leaf = path.filename();
    if (leaf.empty() || leaf == "." || leaf == "..") {
        throw std::invalid_argument("Configuration path must name a file");
    }
    if (path.is_relative()) {
        std::error_code error;
        const auto absolute = fs::absolute(path, error);
        if (error) { throw std::invalid_argument("Cannot resolve configured path"); }
        path_text(absolute.string());
    }
}

std::string resolve_path(std::string_view value, const fs::path& base) {
    path_text(value);
    const fs::path path(value);
    // Do not lexically collapse symlink/.. before filesystem resolution.
    auto result = (path.is_absolute() ? path : base / path).string();
    path_text(result);
    return result;
}

std::string resolve_file_path(std::string_view value, const fs::path& base) {
    auto path = resolve_path(value, base);
    file_path_text(path);
    return path;
}

bool same_file(const fs::path& a, const fs::path& b) {
    std::error_code ec;
    if (fs::equivalent(a, b, ec) && !ec) { return true; }
    const auto resolve = [](const fs::path& path) {
        std::error_code error;
        const auto absolute = fs::absolute(path, error);
        if (error) { throw std::invalid_argument("Cannot resolve configured path"); }
        const auto resolved = fs::weakly_canonical(absolute, error);
        if (error) { throw std::invalid_argument("Cannot resolve configured path"); }
        return resolved;
    };
    return resolve(a) == resolve(b);
}

void reject_aliases(std::string_view target, const auto& paths, const char* message) {
    if (target.empty()) { return; }
    for (const auto path : paths) {
        if (!path.empty() && same_file(target, path)) { throw std::invalid_argument(message); }
    }
}

void reject_alias(std::string_view target, std::initializer_list<std::string_view> paths, const char* message) {
    reject_aliases(target, paths, message);
}

std::string lock_name(const fs::path& path) {
    return "." + path.filename().string() + ".dc24h.lock";
}

const std::string& hub_profile_path(const Settings& settings) {
    return settings.hub_profile_file.empty() ? settings.hub_name_file : settings.hub_profile_file;
}

auto configuration_paths(const Settings& settings) {
    return std::array<std::string_view, 13>{
        settings.source_file, hub_profile_path(settings), settings.hublist_file, settings.motd_file,
        settings.network.tls_certificate, settings.network.tls_private_key, settings.database.password_file,
        settings.database.socket, settings.api.token_file, settings.api.socket_path,
        settings.authentication.key_file, settings.webadmin_auth.token_file, settings.webadmin_auth.socket_path,
    };
}

std::vector<std::string> editor_paths(const Settings& settings) {
    std::vector<std::string> paths;
    if (!settings.source_file.empty()) {
        paths.push_back(settings.source_file + ".dc24h.bak");
        paths.push_back(settings.source_file + ".dc24h.undo");
    }
    for (const auto* editable : {&settings.source_file, &hub_profile_path(settings), &settings.hublist_file}) {
        if (!editable->empty()) {
            const fs::path file(*editable);
            paths.push_back((file.parent_path() / lock_name(file)).string());
        }
    }
    return paths;
}

void validate_file_destinations(const Settings& settings) {
    const auto& text = settings.logging.file_path;
    const auto& json = settings.logging.connection_json_path;
    const auto text_backup = text.empty() ? std::string{} : text + logging::log_backup_suffix;
    const auto json_backup = json.empty() ? std::string{} : json + logging::log_backup_suffix;
    const std::array<std::string_view, 4> log_paths{text, text_backup, json, json_backup};
    const auto configured_paths = configuration_paths(settings);
    for (const auto path : configured_paths) {
        if (!path.empty()) { file_path_text(path); }
    }
    constexpr auto protected_message = "Log file cannot target configuration or credential files";
    constexpr auto distinct_message = "Text log, connection log and their backups require separate paths";
    for (auto path = log_paths.begin(); path != log_paths.end(); ++path) {
        if (path->empty()) { continue; }
        file_path_text(*path);
        reject_aliases(*path, configured_paths, protected_message);
        reject_aliases(*path, std::ranges::subrange(path + 1, log_paths.end()), distinct_message);
    }

    for (const auto& path : editor_paths(settings)) {
        constexpr auto message = "Configuration lock, backup and undo paths are reserved";
        file_path_text(path);
        reject_aliases(path, configured_paths, message);
        reject_aliases(path, log_paths, message);
    }
}

struct ListenerList {
    bool seen{false};
    bool disabled{false};
    void add(Settings& settings, std::vector<network::Endpoint>& listeners, std::string_view value) {
        if (settings.implicit_plain_listener) {
            settings.network.listeners.clear();
            settings.implicit_plain_listener = false;
        }
        if (!seen) { listeners.clear(); seen = true; }
        if (value == "none") {
            if (!listeners.empty() || disabled) {
                throw std::invalid_argument("none cannot be combined with listener addresses");
            }
            disabled = true;
        } else {
            if (disabled || listeners.size() == 16) { throw std::invalid_argument("Invalid listener list"); }
            listeners.push_back(network::parse_endpoint(value));
        }
    }
};

void validate_endpoints(const std::vector<network::Endpoint>& list, std::unordered_set<std::string>& seen) {
    for (const auto& endpoint : list) {
        const bool ipv6 = endpoint.address.find(':') != std::string::npos;
        (void)network::parse_endpoint((ipv6 ? "[" + endpoint.address + "]" : endpoint.address)
                                     + ":" + std::to_string(endpoint.port));
        std::array<unsigned char, 16> address{};
        std::array<char, INET6_ADDRSTRLEN> normalized{};
        const int family = ipv6 ? AF_INET6 : AF_INET;
        if (::inet_pton(family, endpoint.address.c_str(), address.data()) != 1 ||
            ::inet_ntop(family, address.data(), normalized.data(), normalized.size()) == nullptr) {
            throw std::invalid_argument("Invalid listener address");
        }
        const auto key = std::string(normalized.data()) + ":" + std::to_string(endpoint.port);
        // Port zero requests independent ephemeral sockets, so it may be repeated.
        if (endpoint.port != 0 && !seen.insert(key).second) {
            throw std::invalid_argument("Duplicate listener endpoint");
        }
    }
}

std::string read_fd(int fd) {
    struct stat state{};
    if (::fstat(fd, &state) != 0 || !S_ISREG(state.st_mode) || state.st_size < 0 ||
        static_cast<std::uintmax_t>(state.st_size) > max_file_bytes) {
        throw std::invalid_argument("Configuration must be a regular file of at most 64 KiB");
    }
    std::array<char, 4096> buffer{};
    std::string data;
    for (;;) {
        const auto count = ::read(fd, buffer.data(), std::min(buffer.size(), max_file_bytes - data.size() + 1));
        if (count < 0 && errno == EINTR) { continue; }
        if (count < 0) { throw std::invalid_argument("Configuration read failure"); }
        if (count == 0) { break; }
        if (data.size() + static_cast<std::size_t>(count) > max_file_bytes) {
            throw std::invalid_argument("Configuration file exceeds 64 KiB");
        }
        data.append(buffer.data(), static_cast<std::size_t>(count));
    }
    if (!text::valid_configuration_text(data, text::ConfigurationText::file)) {
        throw std::invalid_argument("Configuration contains invalid UTF-8 or formatting characters");
    }
    return data;
}
std::string read_file(const std::string& filename, bool allow_missing = false) {
    file_path_text(filename);
    const int fd = ::open(filename.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY);
    if (fd < 0 && errno == ENOENT && allow_missing) { return {}; }
    if (fd < 0) { throw std::invalid_argument("Cannot open configuration file (regular file required, no symlink)"); }
    struct Close { int fd; ~Close() { ::close(fd); } } close{fd};
    return read_fd(fd);
}

fs::path resolved_ini_path(const std::string& filename) {
    file_path_text(filename);
    const fs::path path(filename);
    std::error_code error;
    const auto parent = fs::canonical(path.has_parent_path() ? path.parent_path() : fs::path("."), error);
    if (error) { throw std::invalid_argument("Cannot resolve configuration file path"); }
    return parent / path.filename();
}

std::string read_motd(const std::string& filename) {
    const auto data = read_file(filename, true);
    std::string message;
    message.reserve(data.size());
    for (std::size_t i = data.starts_with("\xEF\xBB\xBF") ? 3 : 0; i < data.size(); ++i) {
        if (data[i] == '\r' && i + 1 < data.size() && data[i + 1] == '\n') { continue; }
        message.push_back(data[i]);
    }
    if (!text::valid_configuration_text(message, text::ConfigurationText::message)) {
        throw std::invalid_argument("Invalid chat welcome message");
    }
    chat::validate_welcome(message, false);
    return message;
}
} // namespace

void validate(const Settings& settings) {
    database::validate(settings.database);
    api::validate(settings.api);
    const auto& net = settings.network;
    if (!hub::valid_profile(settings.hub_profile)) { throw std::invalid_argument("Invalid hub profile"); }
    if (!settings.hub_name_file.empty() && !settings.hub_profile_file.empty()) {
        throw std::invalid_argument("Configure only one hub profile file");
    }
    const auto& profile_file = hub_profile_path(settings);
    reject_alias(profile_file, {settings.source_file, net.tls_certificate, net.tls_private_key,
        settings.database.password_file, settings.database.socket, settings.api.token_file,
        settings.api.socket_path, settings.authentication.key_file, settings.webadmin_auth.token_file,
        settings.webadmin_auth.socket_path}, "Hub profile must use a separate file");
    hublist::validate(settings.hublist);
    reject_alias(settings.hublist_file, {settings.source_file, profile_file, net.tls_certificate,
        net.tls_private_key, settings.database.password_file, settings.database.socket, settings.api.token_file,
        settings.api.socket_path, settings.authentication.key_file, settings.webadmin_auth.token_file,
        settings.webadmin_auth.socket_path}, "Hublist settings must use a separate file");
    reject_alias(settings.motd_file, {settings.source_file, profile_file, settings.hublist_file,
        net.tls_certificate, net.tls_private_key, settings.database.password_file, settings.database.socket,
        settings.api.token_file, settings.api.socket_path, settings.authentication.key_file,
        settings.webadmin_auth.token_file, settings.webadmin_auth.socket_path}, "MOTD must use a separate public file");
    if (settings.authentication.max_accounts == 0 || settings.authentication.max_accounts > 4096) {
        throw std::invalid_argument("Invalid ADC authentication configuration");
    }
    if (settings.authentication.enabled && (!settings.database.enabled || settings.authentication.key_file.empty() ||
        settings.authentication.max_accounts == 0 || settings.authentication.max_accounts > 4096 ||
        (settings.authentication.require_tls && net.tls_listeners.empty()))) {
        throw std::invalid_argument("ADC authentication requires database, private key and compatible listeners");
    }
    if (!settings.authentication.key_file.empty()) {
        reject_alias(settings.authentication.key_file, {settings.database.password_file, settings.api.token_file,
            settings.source_file, net.tls_private_key, net.tls_certificate}, "ADC authentication key must use a separate private file");
    }
    security::validate(net.security);
    security::validate(net.authentication_limits);
    security::validate(net.roles);
    users::validate(net.users);
    chat::validate_settings(net.chat);
    for (const auto* message : {&net.chat.welcome_message, &net.chat.motd}) {
        if (!text::valid_configuration_text(*message, text::ConfigurationText::message)) {
            throw std::invalid_argument("Invalid chat welcome message");
        }
    }
    for (const auto* value : {&settings.database.host, &settings.database.user, &net.tls_reload_hostname}) {
        if (!text::valid_configuration_text(*value, text::ConfigurationText::technical)) {
            throw std::invalid_argument("Invalid formatting characters in configuration value");
        }
    }
    if (!settings.hub_language_directory.empty()) { path_text(settings.hub_language_directory); }
    search::validate_security(net.search);
    transfers::validate_limits(net.transfers.flood);
    const auto count = net.listeners.size() + net.tls_listeners.size();
    if (count == 0 || count > 16 || net.max_connections == 0 || net.max_connections > 65535 ||
        net.idle_timeout < std::chrono::seconds::zero() || net.idle_timeout > network::max_idle_timeout) {
        throw std::invalid_argument("Invalid listener or connection limits");
    }
    const bool tls = !net.tls_listeners.empty();
    if (tls != (!net.tls_certificate.empty() && !net.tls_private_key.empty()) ||
        (!tls && (!net.tls_certificate.empty() || !net.tls_private_key.empty()))) {
        throw std::invalid_argument("ADCS requires listeners, a certificate and a private key");
    }
    std::unordered_set<std::string> endpoints;
    validate_endpoints(net.listeners, endpoints);
    validate_endpoints(net.tls_listeners, endpoints);
    reject_alias(settings.api.socket_path, {settings.source_file, net.tls_certificate, net.tls_private_key,
        settings.database.password_file, settings.database.socket, settings.api.token_file, settings.authentication.key_file,
        settings.webadmin_auth.token_file}, "API socket cannot target configuration or credential files");
    const auto& log = settings.logging;
    if (log.level != logging::Level::info && log.level != logging::Level::warning && log.level != logging::Level::error && log.level != logging::Level::off) {
        throw std::invalid_argument("Invalid log level");
    }
    if (log.language != i18n::Language::us && log.language != i18n::Language::pl) {
        throw std::invalid_argument("Unknown language (use us or pl)");
    }
    validate_file_destinations(settings);
}

logging::Options logging_options(const Settings& settings) {
    auto options = settings.logging;
    if (options.file_path.empty() && options.connection_json_path.empty()) { return options; }
    options.configuration_identity = settings.source_identity;
    options.protected_paths = editor_paths(settings);
    for (const auto path : configuration_paths(settings)) {
        if (!path.empty()) { options.protected_paths.emplace_back(path); }
    }
    return options;
}

api::ConfigurationSnapshot public_settings(const Settings& settings, bool maintenance) {
    validate(settings);
    if (maintenance && settings.authentication.enabled) { throw std::invalid_argument("Invalid ADC authentication configuration"); }
    const auto timeouts=database::effective_timeouts(settings.database);
    api::ConfigurationSnapshot out;
    out.maintenance=maintenance;out.database_enabled=settings.database.enabled;
    out.timeout_seconds=settings.database.timeout;out.connect_timeout_seconds=timeouts.connect;
    out.read_timeout_seconds=timeouts.read;out.write_timeout_seconds=timeouts.write;
    out.authentication_enabled=settings.authentication.enabled;out.require_tls=settings.authentication.require_tls;
    out.max_accounts=settings.authentication.max_accounts;out.attempts=settings.network.authentication_limits;
    out.login=settings.network.security;out.roles=settings.network.roles;return out;
}

namespace {
bool hublist_section(std::string_view section) noexcept {
    return section == "hublist" || section == "hublist.identity" || section == "hublist.publish" ||
        section == "hublist.entries";
}

Settings parse_file_data(const fs::path& path, const std::string& data, bool hublist_only = false) {
    Settings settings;
    const auto directory = path.parent_path();
    settings.source_file = path.string();
    settings.hub_language_directory = (directory / "language").string();
    std::istringstream input(data);
    std::string section;
    std::unordered_set<std::string> singletons;
    bool numbered_hublist_entries = false;
    ListenerList plain, tls;
    std::string line;
    std::size_t line_number = 0;
    while (std::getline(input, line)) {
        ++line_number;
        if (line.size() > max_line_bytes) {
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

Settings load_ini(const std::string& filename, bool hublist_only) {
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
    auto settings = parse_file_data(path, read_fd(file.get()), hublist_only);
    if (!directory_matches() || ::fstatat(directory.get(), leaf.c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0 ||
        !unchanged(opened, named)) {
        throw std::invalid_argument("Configuration path changed while reading");
    }
    settings.source_identity = storage::identity(opened);
    return settings;
}
} // namespace

Settings load_file(const std::string& filename) {
    return load_ini(filename, false);
}

namespace {
ReviewOptions review_options(const Settings& settings) {
    const auto log_level = [&] {
        switch (settings.logging.level) {
        case logging::Level::info: return "info";
        case logging::Level::warning: return "warning";
        case logging::Level::error: return "error";
        case logging::Level::off: return "off";
        }
        throw std::invalid_argument("Invalid logging level");
    }();
    return {{{"network_max_connections", std::to_string(settings.network.max_connections)},
             {"network_idle_timeout", std::to_string(settings.network.idle_timeout.count())},
             {"logging_level", log_level},
             {"general_language", settings.logging.language == i18n::Language::pl ? "pl" : "us"}}};
}

bool apply_review_change(Settings& settings, std::string_view key, std::string_view value) {
    try {
        if (key == "network_max_connections") {
            settings.network.max_connections = positive_number(value, 65535);
        } else if (key == "network_idle_timeout") {
            settings.network.idle_timeout = idle_timeout(value);
        } else if (key == "logging_level") {
            settings.logging.level = level(value);
        } else if (key == "general_language") {
            if (value != "us" && value != "pl") { return false; }
            settings.logging.language = value == "pl" ? i18n::Language::pl : i18n::Language::us;
        } else {
            throw std::invalid_argument("Unknown review option");
        }
    } catch (const std::invalid_argument&) {
        // Unknown keys are rejected at the HTTP boundary. Bad values are a
        // validation result, not an invitation to reveal the INI parser error.
        return false;
    }
    return true;
}
} // namespace

Review::Review(const Settings& active)
    : filename_(active.source_file.empty() ? "" : resolved_ini_path(active.source_file).string()), active_(review_options(active)) {
    if (filename_.empty()) { throw std::invalid_argument("Configuration review needs --config"); }
    validate(active);
    if (RAND_bytes(revision_key_.data(), static_cast<int>(revision_key_.size())) != 1) {
        throw std::runtime_error("Cannot initialize configuration revision");
    }
}

Review::~Review() { OPENSSL_cleanse(revision_key_.data(), revision_key_.size()); }

std::string Review::revision_for(std::string_view file) const {
    unsigned char digest[EVP_MAX_MD_SIZE]{};
    unsigned int length{};
    const auto* bytes = HMAC(EVP_sha256(), revision_key_.data(), static_cast<int>(revision_key_.size()),
        reinterpret_cast<const unsigned char*>(file.data()), file.size(), digest, &length);
    if (!bytes || length != 32) { throw std::runtime_error("Cannot compute configuration revision"); }
    constexpr char hex[] = "0123456789abcdef";
    std::string result(64, '0');
    for (std::size_t i = 0; i < 32; ++i) {
        result[2 * i] = hex[digest[i] >> 4];
        result[2 * i + 1] = hex[digest[i] & 0x0f];
    }
    OPENSSL_cleanse(digest, sizeof(digest));
    return result;
}

ReviewSnapshot Review::read() const {
    const auto data = read_file(filename_);
    const auto saved_settings = parse_file_data(filename_, data);
    validate(saved_settings);
    ReviewSnapshot result;
    result.revision = revision_for(data);
    result.saved = review_options(saved_settings);
    result.active = active_;
    result.matches_active = true;
    for (std::size_t i = 0; i < result.saved.size(); ++i) {
        if (result.saved[i].value != result.active[i].value) { result.matches_active = false; }
    }
    return result;
}

namespace {
std::string patch_ini(std::string source, const std::vector<std::pair<std::string, std::string>>& changes);
}

bool Review::validate_candidate(std::string_view revision,
    const std::vector<std::pair<std::string, std::string>>& changes) const {
    if (changes.empty() || changes.size() > 4) { throw std::invalid_argument("Invalid review change set"); }
    // Keep direct C++ validation consistent with write_candidate(). The HTTP
    // form parser already refuses duplicates, but callers of Review need the
    // same guarantee even when they bypass that transport boundary.
    for (std::size_t i = 0; i < changes.size(); ++i) {
        for (std::size_t j = 0; j < i; ++j) {
            if (changes[i].first == changes[j].first) { throw std::invalid_argument("Duplicate review option"); }
        }
    }
    const auto data = read_file(filename_);
    if (revision_for(data) != revision) { throw StaleReview(); }
    auto candidate = parse_file_data(filename_, data);
    validate(candidate); // Reject an already invalid saved file.
    for (const auto& [key, value] : changes) {
        if (!apply_review_change(candidate, key, value)) { return false; }
    }
    try {
        validate(candidate);
        // The review must check the bytes that would actually be written:
        // appending a missing INI key can overflow file or line limits.
        validate(parse_file_data(filename_, patch_ini(data, changes)));
    } catch (const std::invalid_argument&) {
        return false;
    }
    return true;
}

namespace {
struct OwnedFd {
    int fd{-1};
    explicit OwnedFd(int value) noexcept : fd(value) {}
    ~OwnedFd() { if (fd >= 0) { (void)::close(fd); } }
    OwnedFd(const OwnedFd&) = delete;
    OwnedFd& operator=(const OwnedFd&) = delete;
};

[[noreturn]] void unsafe_file() { throw std::invalid_argument("Unsafe configuration storage"); }
void checked_regular(const struct stat& state, bool secret) {
    if (!S_ISREG(state.st_mode) || state.st_nlink != 1 || state.st_uid != ::geteuid() ||
        (state.st_mode & (secret ? 0077 : 0022)) != 0 || state.st_size < 0 ||
        static_cast<std::uintmax_t>(state.st_size) > max_file_bytes) { unsafe_file(); }
}
bool unchanged(const struct stat& a, const struct stat& b) noexcept {
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_size == b.st_size &&
        a.st_mode == b.st_mode && a.st_uid == b.st_uid &&
        a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec &&
        a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}
struct FileBytes { std::string text; struct stat state{}; };

class LockedConfig final {
public:
    explicit LockedConfig(const std::string& filename)
        : leaf_(fs::path(filename).filename().string()),
          directory_(::open((fs::path(filename).has_parent_path() ? fs::path(filename).parent_path() : fs::path(".")).c_str(),
              O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)),
          lock_(-1) {
        if (leaf_.empty() || leaf_.size() > 180 || leaf_ == "." || leaf_ == ".." || directory_.fd < 0) { unsafe_file(); }
        struct stat directory_state{};
        if (::fstat(directory_.fd, &directory_state) != 0 || !S_ISDIR(directory_state.st_mode) ||
            directory_state.st_uid != ::geteuid() || (directory_state.st_mode & 0022) != 0) { unsafe_file(); }
        lock_.fd = ::openat(directory_.fd, lock_name(leaf_).c_str(),
            O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
        struct stat lock_state{};
        if (lock_.fd < 0 || ::fstat(lock_.fd, &lock_state) != 0) { unsafe_file(); }
        checked_regular(lock_state, true);
        if ((lock_state.st_mode & 0777) != 0600 || ::flock(lock_.fd, LOCK_EX | LOCK_NB) != 0) { unsafe_file(); }
    }
    [[nodiscard]] FileBytes primary() const { return load(leaf_, false); }
    [[nodiscard]] FileBytes backup() const { return load(leaf_ + ".dc24h.bak", true); }
    void check_primary(const struct stat& expected) const {
        struct stat actual{};
        if (::fstatat(directory_.fd, leaf_.c_str(), &actual, AT_SYMLINK_NOFOLLOW) != 0 || !unchanged(expected, actual)) {
            throw StaleReview();
        }
    }
    void persist_backup(std::string_view bytes) const { persist(leaf_ + ".dc24h.bak", bytes, 0600); }
    void persist_undo(std::string_view bytes) const { persist(leaf_ + ".dc24h.undo", bytes, 0600); }
    void persist_primary(std::string_view bytes, mode_t mode) const { persist(leaf_, bytes, mode & 0777); }
private:
    std::string leaf_;
    OwnedFd directory_;
    OwnedFd lock_;

    [[nodiscard]] FileBytes load(const std::string& name, bool secret) const {
        OwnedFd file(::openat(directory_.fd, name.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
        if (file.fd < 0) { unsafe_file(); }
        FileBytes result;
        if (::fstat(file.fd, &result.state) != 0) { unsafe_file(); }
        checked_regular(result.state, secret);
        result.text = read_fd(file.fd);
        struct stat after{};
        if (::fstat(file.fd, &after) != 0 || !unchanged(result.state, after)) { throw StaleReview(); }
        return result;
    }
    void persist(const std::string& name, std::string_view bytes, mode_t mode) const {
        if (bytes.size() > max_file_bytes) { unsafe_file(); }
        struct stat previous{};
        if (::fstatat(directory_.fd, name.c_str(), &previous, AT_SYMLINK_NOFOLLOW) == 0) {
            checked_regular(previous, name != leaf_);
        } else if (errno != ENOENT) { unsafe_file(); }
        std::array<unsigned char, 12> random{};
        if (RAND_bytes(random.data(), static_cast<int>(random.size())) != 1) { unsafe_file(); }
        constexpr char hex[] = "0123456789abcdef";
        std::string temporary = "." + leaf_ + ".tmp-";
        for (const auto byte : random) { temporary += hex[byte >> 4]; temporary += hex[byte & 15]; }
        OwnedFd fd(::openat(directory_.fd, temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
        if (fd.fd < 0) { unsafe_file(); }
        bool renamed = false;
        try {
            if (::fchmod(fd.fd, mode) != 0) { unsafe_file(); }
            std::size_t offset = 0;
            while (offset < bytes.size()) {
                const auto count = ::write(fd.fd, bytes.data() + offset, bytes.size() - offset);
                if (count < 0 && errno == EINTR) { continue; }
                if (count <= 0) { unsafe_file(); }
                offset += static_cast<std::size_t>(count);
            }
            if (::fsync(fd.fd) != 0 || ::renameat(directory_.fd, temporary.c_str(), directory_.fd, name.c_str()) != 0) {
                unsafe_file();
            }
            renamed = true;
            if (::fsync(directory_.fd) != 0) { throw WriteOutcomeUnknown(); }
        } catch (...) {
            if (!renamed) { (void)::unlinkat(directory_.fd, temporary.c_str(), 0); }
            throw;
        }
    }
};

struct IniField { const char* section; const char* key; };
IniField ini_field(std::string_view key) {
    if (key == "network_max_connections") { return {"network", "max_connections"}; }
    if (key == "network_idle_timeout") { return {"network", "idle_timeout"}; }
    if (key == "logging_level") { return {"logging", "level"}; }
    if (key == "general_language") { return {"general", "language"}; }
    throw std::invalid_argument("Unknown review option");
}
std::string patch_ini(std::string source, const std::vector<std::pair<std::string, std::string>>& changes) {
    for (const auto& [name, value] : changes) {
        const auto target = ini_field(name);
        std::string section;
        bool found = false;
        std::size_t pos = 0;
        while (pos < source.size()) {
            const auto end = source.find('\n', pos);
            const auto line_end = end == std::string::npos ? source.size() : end;
            std::string_view line(source.data() + pos, line_end - pos);
            const bool cr = !line.empty() && line.back() == '\r';
            if (cr) { line.remove_suffix(1); }
            if (pos == 0 && line.starts_with("\xEF\xBB\xBF")) { line.remove_prefix(3); }
            const auto text = trim(line);
            if (text.size() >= 3 && text.front() == '[' && text.back() == ']') {
                section = trim(std::string_view(text).substr(1, text.size() - 2));
            } else if (section == target.section) {
                const auto equal = text.find('=');
                if (equal != std::string::npos && trim(std::string_view(text).substr(0, equal)) == target.key) {
                    source.replace(pos, line_end - pos, std::string(target.key) + " = " + value + (cr ? "\r" : ""));
                    found = true;
                    break;
                }
            }
            if (end == std::string::npos) { break; }
            pos = end + 1;
        }
        if (!found) {
            if (!source.empty() && source.back() != '\n') { source += '\n'; }
            source += std::string("[") + target.section + "]\n" + target.key + " = " + value + "\n";
        }
    }
    if (source.size() > max_file_bytes) { throw std::invalid_argument("Configuration exceeds size limit"); }
    return source;
}

void authorize_idle_disable(IdleDisableAuthorization authorization) {
    if (authorization != IdleDisableAuthorization::confirmed) { throw IdleDisableRefused(authorization); }
}

std::shared_ptr<const hub::LanguagePack> load_hub_language(const std::string& directory, std::string_view code) {
    if (!hub::valid_language_code(code)) { throw std::invalid_argument("Invalid hub language code"); }
    const bool english = code == hub::default_language;
    const auto folder = fs::path(directory) / code;
    std::error_code error;
    if (directory.empty() || !fs::is_directory(fs::symlink_status(folder, error))) {
        if (english) { return {}; }
        throw std::invalid_argument("Hub language pack is unavailable");
    }
    const auto bytes = read_file((folder / "messages.tsv").string(), english);
    if (english && bytes.empty()) { return {}; }
    std::string_view remaining(bytes);
    if (remaining.starts_with("\xEF\xBB\xBF")) { remaining.remove_prefix(3); }
    auto pack = std::make_shared<hub::LanguagePack>();
    pack->code = code;
    while (!remaining.empty()) {
        const auto end = remaining.find('\n');
        auto line = remaining.substr(0, end);
        remaining.remove_prefix(end == std::string_view::npos ? remaining.size() : end + 1);
        if (line.ends_with('\r')) { line.remove_suffix(1); }
        if (line.empty() || line.starts_with('#')) { continue; }
        const auto delimiter = line.find('\t');
        if (delimiter == std::string_view::npos) { throw std::invalid_argument("Invalid hub language entry"); }
        const auto source = line.substr(0, delimiter);
        const auto translation = line.substr(delimiter + 1);
        if (source.empty() || translation.empty() || source.size() > 512 || translation.size() > 512 ||
            !text::valid_public_text(source) || !text::valid_public_text(translation) ||
            !pack->messages.emplace(source, translation).second) {
            throw std::invalid_argument("Invalid or duplicate hub language entry");
        }
    }
    if (!english && pack->messages.empty()) { throw std::invalid_argument("Empty hub language pack"); }
    return pack;
}
} // namespace

HubProfile::HubProfile(const Settings& settings)
    : filename_(settings.hub_profile_file.empty() ? settings.hub_name_file : settings.hub_profile_file),
      language_directory_(settings.hub_language_directory),
      full_profile_(!settings.hub_profile_file.empty()) {
    auto profile = settings.hub_profile;
    profile.user_capacity.emplace(settings.network.users);
    if (full_profile_) {
        const auto bytes = read_file(filename_);
        std::string_view remaining(bytes);
        const auto field = [&](std::string_view prefix, bool last = false) {
            if (!remaining.starts_with(prefix)) { throw std::invalid_argument("Invalid saved hub profile"); }
            const auto end = remaining.find('\n');
            if (end == std::string_view::npos && !last) { throw std::invalid_argument("Incomplete saved hub profile"); }
            auto value = remaining.substr(prefix.size(), end == std::string_view::npos ? end : end - prefix.size());
            if (value.ends_with('\r')) { value.remove_suffix(1); }
            remaining.remove_prefix(end == std::string_view::npos ? remaining.size() : end + 1);
            return std::string(value);
        };
        profile.name = field("name=");
        profile.description = field("description=");
        profile.topic = field("topic=", true);
        if (remaining.starts_with("bot_nickname=")) {
            profile.bot_nickname = field("bot_nickname=");
            profile.bot_description = field("bot_description=", true);
        }
        if (remaining.starts_with("send_user_info=")) {
            profile.saved_send_user_info = send_user_info_value(field("send_user_info=", true));
        }
        if (remaining.starts_with("language=")) {
            auto code = field("language=", true);
            if (!hub::valid_language_code(code)) { throw std::invalid_argument("Invalid saved hub language code"); }
            profile.saved_language = std::move(code);
        }
        std::unordered_set<std::string_view> user_keys;
        while (!remaining.empty()) {
            const auto end = remaining.find('\n');
            const auto line = remaining.substr(0, end);
            remaining.remove_prefix(end == std::string_view::npos ? remaining.size() : end + 1);
            const auto equal = line.find('=');
            if (equal == std::string_view::npos || !line.starts_with("users.")) {
                throw std::invalid_argument("Unexpected content in saved hub profile");
            }
            const auto key = line.substr(6, equal - 6);
            if (!user_keys.insert(key).second) { throw std::invalid_argument("Duplicate saved user limit key"); }
            auto value = line.substr(equal + 1);
            if (value.ends_with('\r')) { value.remove_suffix(1); }
            if (const auto share = users::share_setting(key)) {
                share->set(profile.share_limits, users::parse_share_size(value));
            } else if (const auto capacity = users::user_capacity_key(key)) {
                capacity->set(*profile.user_capacity, capacity->parse(value));
            } else {
                throw std::invalid_argument("Invalid saved user limit key");
            }
        }
    } else if (editable()) {
        profile.name = read_file(filename_);
        if (profile.name.ends_with('\n')) {
            profile.name.pop_back();
            if (profile.name.ends_with('\r')) { profile.name.pop_back(); }
        }
    }
    if (!hub::valid_profile(profile)) { throw std::invalid_argument("Invalid saved hub profile"); }
    try { profile.language_pack = load_hub_language(language_directory_,
        profile.saved_language ? std::string_view(*profile.saved_language) : hub::default_language); }
    catch (const std::invalid_argument&) { profile.language_pack.reset(); }
    current_ = std::make_shared<const hub::Profile>(std::move(profile));
}

std::shared_ptr<const hub::Profile> HubProfile::get() const noexcept { return std::atomic_load(&current_); }

std::vector<std::string> HubProfile::language_codes() const {
    std::vector<std::string> codes{std::string(hub::default_language)};
    if (language_directory_.empty()) { return codes; }
    std::error_code error;
    for (fs::directory_iterator item(language_directory_, error), end; !error && item != end; item.increment(error)) {
        const auto code = item->path().filename().string();
        if (code == hub::default_language || !hub::valid_language_code(code)) { continue; }
        try {
            (void)load_hub_language(language_directory_, code);
            codes.push_back(code);
        } catch (const std::invalid_argument&) { continue; }
    }
    std::sort(codes.begin() + 1, codes.end());
    return codes;
}

void HubProfile::set_language(std::string_view code, std::string_view expected) {
    if (!profile_editable()) { throw std::invalid_argument("Hub language is read-only"); }
    edit([&](auto& profile) {
        if (!expected.empty() && expected != profile.language_code()) { throw StaleReview(); }
        try { profile.language_pack = load_hub_language(language_directory_, code); }
        catch (const std::invalid_argument&) {
            if (code != hub::default_language) { throw; }
            profile.language_pack.reset();
        }
        profile.saved_language = code;
    });
}

void HubProfile::update(hub::Profile profile) {
    edit([&](auto& current) { current = std::move(profile); });
}

void HubProfile::edit(const std::function<void(hub::Profile&)>& change) {
    if (!editable()) { throw std::invalid_argument("Hub profile is read-only"); }
    std::lock_guard lock(write_mutex_);
    const auto previous = get();
    auto profile = *previous;
    change(profile);
    if (!hub::valid_profile(profile)) { throw std::invalid_argument("Invalid hub profile update"); }
    if (!full_profile_ && (profile.description != previous->description || profile.topic != previous->topic ||
        profile.bot_nickname != previous->bot_nickname || profile.bot_description != previous->bot_description ||
        profile.share_limits != previous->share_limits || profile.user_capacity != previous->user_capacity ||
        profile.default_send_user_info != previous->default_send_user_info ||
        profile.saved_send_user_info != previous->saved_send_user_info ||
        profile.saved_language != previous->saved_language || profile.language_pack != previous->language_pack)) {
        throw std::invalid_argument("Only the hub name is editable");
    }
    auto updated = std::make_shared<const hub::Profile>(std::move(profile));
    auto bytes = full_profile_ ? "name=" + updated->name + "\ndescription=" + updated->description +
        "\ntopic=" + updated->topic + "\nbot_nickname=" + updated->bot_nickname +
        "\nbot_description=" + updated->bot_description + '\n' : updated->name + '\n';
    if (full_profile_) {
        if (const auto saved = updated->saved_send_user_info) {
            bytes += *saved ? "send_user_info=1\n" : "send_user_info=0\n";
        }
        if (updated->saved_language) { bytes += "language=" + *updated->saved_language + '\n'; }
        for (const auto& setting : users::share_settings()) {
            bytes.append("users.").append(setting.key()).append("=").append(std::to_string(setting.value(updated->share_limits))).append("\n");
        }
        if (updated->user_capacity) {
            for (const auto& key : users::user_capacity_keys()) {
                if (const auto saved = key.limit(*updated->user_capacity).saved) {
                    bytes.append("users.").append(key.name()).append("=").append(std::to_string(*saved)).append("\n");
                }
            }
        }
    }
    LockedConfig storage(filename_);
    const auto current = storage.primary();
    storage.check_primary(current.state);
    try { storage.persist_primary(bytes, current.state.st_mode); }
    catch (const WriteOutcomeUnknown&) {
        std::atomic_store(&current_, std::move(updated));
        throw;
    }
    std::atomic_store(&current_, std::move(updated));
}

Hublist::Hublist(const Settings& settings) : filename_(settings.hublist_file) {
    auto current = editable() ? load_ini(filename_, true).hublist : settings.hublist;
    hublist::validate(current);
    current_ = std::make_shared<const hublist::Settings>(std::move(current));
}

std::shared_ptr<const hublist::Settings> Hublist::get() const noexcept { return std::atomic_load(&current_); }

void Hublist::update(hublist::Settings settings) {
    edit([&](auto& current) { current = std::move(settings); });
}

void Hublist::edit(const std::function<void(hublist::Settings&)>& change) {
    if (!editable()) { throw std::invalid_argument("Hublist settings are read-only"); }
    std::lock_guard lock(write_mutex_);
    const auto previous = get();
    auto settings = *previous;
    change(settings);
    hublist::validate(settings);
    if (*previous == settings) { return; }
    const auto bytes = hublist::ini(settings);
    auto updated = std::make_shared<const hublist::Settings>(std::move(settings));
    LockedConfig storage(filename_);
    const auto current = storage.primary();
    storage.check_primary(current.state);
    try { storage.persist_primary(bytes, current.state.st_mode); }
    catch (const WriteOutcomeUnknown&) {
        std::atomic_store(&current_, std::move(updated));
        throw;
    }
    std::atomic_store(&current_, std::move(updated));
}

void reload_hub_files(const Settings& settings, HubProfile& profile, Hublist& hublist) {
    const auto& profile_file = settings.hub_profile_file.empty() ? settings.hub_name_file : settings.hub_profile_file;
    if (profile_file != profile.filename_ || settings.hublist_file != hublist.filename_ ||
        profile.full_profile_ != !settings.hub_profile_file.empty() ||
        profile.language_directory_ != settings.hub_language_directory) {
        throw ReloadRequiresRestart();
    }
    std::scoped_lock lock(profile.write_mutex_, hublist.write_mutex_);
    const HubProfile proposed_profile(settings);
    const Hublist proposed_hublist(settings);
    if (*profile.get() != *proposed_profile.get()) { std::atomic_store(&profile.current_, proposed_profile.get()); }
    if (*hublist.get() != *proposed_hublist.get()) { std::atomic_store(&hublist.current_, proposed_hublist.get()); }
}

std::string Review::write_candidate(std::string_view revision,
    const std::vector<std::pair<std::string, std::string>>& changes, IdleDisableAuthorization idle_disable) const {
    if (changes.empty() || changes.size() > 4) { throw std::invalid_argument("Invalid change set"); }
    std::map<std::string, std::string> unique;
    for (const auto& [key, value] : changes) {
        (void)ini_field(key);
        if (!unique.emplace(key, value).second) { throw std::invalid_argument("Duplicate change"); }
    }
    LockedConfig storage(filename_);
    const auto current = storage.primary();
    if (revision_for(current.text) != revision) { throw StaleReview(); }
    auto candidate = parse_file_data(filename_, current.text);
    validate(candidate);
    for (const auto& [key, value] : changes) {
        if (!apply_review_change(candidate, key, value)) { throw std::invalid_argument("Invalid proposed setting"); }
        if (key == "network_idle_timeout" && candidate.network.idle_timeout.count() == 0) {
            authorize_idle_disable(idle_disable);
        }
    }
    validate(candidate);
    const auto updated = patch_ini(current.text, changes);
    validate(parse_file_data(filename_, updated));
    storage.check_primary(current.state);
    storage.persist_backup(current.text);
    storage.check_primary(current.state);
    storage.persist_primary(updated, current.state.st_mode);
    return revision_for(updated);
}

std::string Review::restore_backup(std::string_view revision, IdleDisableAuthorization idle_disable) const {
    LockedConfig storage(filename_);
    const auto current = storage.primary();
    if (revision_for(current.text) != revision) { throw StaleReview(); }
    const auto backup = storage.backup();
    const auto candidate = parse_file_data(filename_, backup.text);
    validate(candidate);
    // A second restore of the same bytes would replace the only undo copy
    // with the already-restored configuration, losing the pre-restore state.
    if (backup.text == current.text) { throw StaleReview(); }
    if (candidate.network.idle_timeout.count() == 0) { authorize_idle_disable(idle_disable); }
    storage.check_primary(current.state);
    storage.persist_undo(current.text);
    storage.check_primary(current.state);
    storage.persist_primary(backup.text, current.state.st_mode);
    return revision_for(backup.text);
}

namespace {
bool takes_option_value(std::string_view key) noexcept {
    constexpr std::string_view options[] = {
        "--config", "--listen", "--adcs-listen", "--tls-cert", "--tls-key",
        "--max-connections", "--max-sessions", "--max-users", "--idle-timeout", "--log-file",
        "--log-level", "--log-chat", "--log-connections", "--language", "--max-per-ip",
        "--accepts-per-minute", "--frames-per-second", "--max-invalid-frames", "--tls-handshake-timeout",
        "--partial-frame-timeout", "--discard-timeout", "--backup-database", "--restore-database",
    };
    return std::ranges::find(options, key) != std::ranges::end(options);
}

bool has_option_value(int i, int argc, char* const argv[]) noexcept {
    return i + 1 < argc && !std::string_view(argv[i + 1]).starts_with("--");
}
} // namespace

i18n::Language argument_language(int argc, char* const argv[]) noexcept {
    auto language = i18n::Language::us;
    for (int i = 1; i < argc; ++i) {
        const std::string_view key(argv[i]);
        if (!takes_option_value(key) || !has_option_value(i, argc, argv)) { continue; }
        const std::string_view value(argv[++i]);
        if (key == "--language") {
            if (value == "pl") { language = i18n::Language::pl; }
            else if (value == "us") { language = i18n::Language::us; }
        }
    }
    return language;
}

CommandLine parse_arguments(int argc, char* const argv[]) {
    CommandLine result;
    std::string filename;
    bool has_config = false;
    bool operational = false;
    for (int i = 1; i < argc; ++i) {
        const std::string_view key(argv[i]);
        if (key == "--help") { result.show_help = true; continue; }
        if (key == "--version") { result.show_version = true; continue; }
        if (key == "--check-config" || key == "--check-database" || key == "--migrate-database" || key == "--database-status" || key == "--show-configuration") { operational = true; continue; }
        if (key == "--config") {
            if (has_config || !has_option_value(i, argc, argv)) {
                throw std::invalid_argument("Provide --config only once with a file");
            }
            filename = argv[++i]; has_config = true; operational = true; continue;
        }
        if (takes_option_value(key)) {
            if (!has_option_value(i, argc, argv)) { throw std::invalid_argument("Missing option value"); }
            if (key != "--language") { operational = true; }
            ++i; continue;
        }
        throw std::invalid_argument("Unknown option");
    }
    if ((result.show_help || result.show_version) && (operational || (result.show_help && result.show_version))) {
        throw std::invalid_argument("Help/version cannot be combined with operational options");
    }
    if (has_config) { result.settings = load_file(filename); }
    ListenerList plain, tls;
    for (int i = 1; i < argc; ++i) {
        const std::string_view key(argv[i]);
        if (key == "--config") { ++i; continue; }
        if (key == "--check-config") { result.check_only = true; continue; }
        if (key == "--check-database") { result.check_database = true; continue; }
        if (key == "--migrate-database") { result.migrate_database = true; continue; }
        if (key == "--database-status") { result.database_status = true; continue; }
        if (key == "--show-configuration") { result.show_configuration = true; continue; }
        if (key == "--help" || key == "--version") { continue; }
        const std::string_view value(argv[++i]);
        if (key == "--listen") { plain.add(result.settings, result.settings.network.listeners, value); }
        else if (key == "--adcs-listen") { tls.add(result.settings, result.settings.network.tls_listeners, value); }
        else if (key == "--tls-cert") {
            file_path_text(value); result.settings.network.tls_certificate = value;
        } else if (key == "--tls-key") {
            file_path_text(value); result.settings.network.tls_private_key = value;
        } else if (key == "--max-connections") {
            result.settings.network.max_connections = positive_number(value, 65535);
        } else if (key == "--max-sessions") {
            result.settings.network.users.max_sessions = positive_number(value, 65535);
        } else if (key == "--max-users") {
            result.settings.network.users.max_users = positive_number(value, 65535);
        } else if (key == "--idle-timeout") {
            result.settings.network.idle_timeout = idle_timeout(value);
        } else if (key == "--max-per-ip") {
            result.settings.network.security.max_connections_per_ip = positive_number(value, 65535);
        } else if (key == "--accepts-per-minute") {
            result.settings.network.security.max_accepts_per_minute = positive_number(value, 100000);
        } else if (key == "--frames-per-second") {
            result.settings.network.security.max_frames_per_second = positive_number(value, 100000);
        } else if (key == "--max-invalid-frames") {
            result.settings.network.security.max_invalid_frames = positive_number(value, 65535);
        } else if (key == "--tls-handshake-timeout") {
            result.settings.network.security.tls_handshake_timeout = std::chrono::seconds(positive_number(value, 3600));
        } else if (key == "--partial-frame-timeout") {
            result.settings.network.security.partial_frame_timeout = std::chrono::seconds(positive_number(value, 3600));
        } else if (key == "--discard-timeout") {
            result.settings.network.security.discard_timeout = std::chrono::seconds(positive_number(value, 3600));
        } else if (key == "--log-level") { result.settings.logging.level = level(value); }
        else if (key == "--log-chat") { result.settings.logging.chat = connection_logging(value); }
        else if (key == "--log-connections") { result.settings.logging.connections = connection_logging(value); }
        else if (key == "--log-file") {
            file_path_text(value); result.settings.logging.file_path = value == "-" ? "" : std::string(value);
        } else if (key == "--language") { result.settings.logging.language = i18n::parse_language(value); }
        else if (key == "--backup-database") {
            if (!result.backup_database.empty()) { throw std::invalid_argument("Provide --backup-database only once"); }
            file_path_text(value); result.backup_database = std::string(value);
        } else if (key == "--restore-database") {
            if (!result.restore_database.empty()) { throw std::invalid_argument("Provide --restore-database only once"); }
            file_path_text(value); result.restore_database = std::string(value);
        }
    }
    if (static_cast<int>(result.check_only) + static_cast<int>(result.check_database) +
        static_cast<int>(result.migrate_database) + static_cast<int>(result.database_status) + static_cast<int>(result.show_configuration) +
        static_cast<int>(!result.backup_database.empty()) + static_cast<int>(!result.restore_database.empty()) > 1) {
        throw std::invalid_argument("Database actions and configuration check are mutually exclusive");
    }
    if ((result.check_database || result.migrate_database || result.database_status ||
         !result.backup_database.empty() || !result.restore_database.empty()) && !result.settings.database.enabled) {
        throw std::invalid_argument("Database is disabled");
    }
    validate(result.settings);
    return result;
}
} // namespace dc24h::configuration
