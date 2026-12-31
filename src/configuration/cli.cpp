#include "internal.hpp"

namespace dc24h::configuration {
using namespace detail;

namespace {
bool takes_option_value(std::string_view key) noexcept {
    constexpr std::string_view options[] = {
        "--config", "--listen", "--adcs-listen", "--tls-cert", "--tls-key",
        "--max-connections", "--max-sessions", "--max-users", "--idle-timeout", "--log-file",
        "--log-level", "--log-chat", "--log-connections", "--language", "--max-per-ip",
        "--accepts-per-minute", "--frames-per-second", "--max-invalid-frames", "--tls-handshake-timeout",
        "--partial-frame-timeout", "--discard-timeout", "--backup-database", "--restore-database",
        "--verify-database-backup",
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

CommandLine parse_arguments(int argc, char* const argv[], Settings initial) {
    CommandLine result;
    result.settings = std::move(initial);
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
            result.settings.network.users.max_users = positive_number(value, users::Limits::max_capacity);
            result.settings.max_users_from_cli = true;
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
        } else if (key == "--verify-database-backup") {
            if (!result.verify_database_backup.empty()) {
                throw std::invalid_argument("Provide --verify-database-backup only once");
            }
            file_path_text(value); result.verify_database_backup = std::string(value);
        }
    }
    if (static_cast<int>(result.check_only) + static_cast<int>(result.check_database) +
        static_cast<int>(result.migrate_database) + static_cast<int>(result.database_status) + static_cast<int>(result.show_configuration) +
        static_cast<int>(!result.backup_database.empty()) + static_cast<int>(!result.restore_database.empty()) +
        static_cast<int>(!result.verify_database_backup.empty()) > 1) {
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
