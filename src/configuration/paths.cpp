#include "internal.hpp"
#ifdef _WIN32
#include "dc24h/platform/windows.hpp"
#endif

namespace dc24h::configuration::detail {

void path_text(std::string_view value) {
    if (value.empty()) { throw std::invalid_argument("Empty configuration path"); }
#ifdef _WIN32
    constexpr std::size_t path_limit = 32767;
#else
    constexpr std::size_t path_limit = PATH_MAX;
#endif
    if (value.size() >= path_limit) { throw std::invalid_argument("Configuration path is too long"); }
    if (!text::valid_configuration_text(value, text::ConfigurationText::path)) {
        throw std::invalid_argument("Configuration path contains invalid UTF-8 or formatting characters");
    }
}

void file_path_text(std::string_view value) {
    path_text(value);
    const auto path = file_path(value);
    const auto leaf = path.filename();
    if (leaf.empty() || leaf == "." || leaf == "..") {
        throw std::invalid_argument("Configuration path must name a file");
    }
    if (path.is_relative()) {
        std::error_code error;
        const auto absolute = fs::absolute(path, error);
        if (error) { throw std::invalid_argument("Cannot resolve configured path"); }
        path_text(path_text_utf8(absolute));
    }
}

std::string resolve_path(std::string_view value, const fs::path& base) {
    path_text(value);
    const auto path = file_path(value);
    // Do not lexically collapse symlink/.. before filesystem resolution.
    auto result = path_text_utf8(path.is_absolute() ? path : base / path);
    path_text(result);
    return result;
}

std::string resolve_file_path(std::string_view value, const fs::path& base) {
    auto path = resolve_path(value, base);
    file_path_text(path);
    return path;
}


namespace {
bool same_file(const fs::path& a, const fs::path& b) {
    std::error_code ec;
    if (fs::equivalent(a, b, ec) && !ec) {
#ifdef _WIN32
        return true;
#else
        // Confirm an apparent match with both files held open. The editor can
        // replace its backup and primary while another thread validates paths.
        const storage::FileDescriptor left(::open(a.c_str(), O_PATH | O_CLOEXEC));
        const storage::FileDescriptor right(::open(b.c_str(), O_PATH | O_CLOEXEC));
        struct stat left_state{}, right_state{};
        if (!left || !right || ::fstat(left.get(), &left_state) != 0 || ::fstat(right.get(), &right_state) != 0 ||
            storage::identity(left_state) == storage::identity(right_state)) { return true; }
#endif
    }
    const auto resolve = [](const fs::path& path) {
        std::error_code error;
        const auto absolute = fs::absolute(path, error);
        if (error) { throw std::invalid_argument("Cannot resolve configured path"); }
        const auto resolved = fs::weakly_canonical(absolute, error);
        if (error) { throw std::invalid_argument("Cannot resolve configured path"); }
        return resolved;
    };
    const auto left = resolve(a);
    const auto right = resolve(b);
#ifdef _WIN32
    return CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_EQUAL;
#else
    return left == right;
#endif
}

void reject_aliases(std::string_view target, const auto& paths, const char* message) {
    if (target.empty()) { return; }
    for (const auto path : paths) {
        if (!path.empty() && same_file(file_path(target), file_path(path))) { throw std::invalid_argument(message); }
    }
}
} // namespace

void reject_alias(std::string_view target, std::initializer_list<std::string_view> paths, const char* message) {
    reject_aliases(target, paths, message);
}

std::string lock_name(const fs::path& path) {
    return "." + path_text_utf8(path.filename()) + ".dc24h.lock";
}

const std::string& hub_profile_path(const Settings& settings) {
    return settings.hub_profile_file.empty() ? settings.hub_name_file : settings.hub_profile_file;
}

std::array<std::string_view, 13> configuration_paths(const Settings& settings) {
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
            const auto file = file_path(*editable);
            paths.push_back(path_text_utf8(file.parent_path() / file_path(lock_name(file))));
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

} // namespace dc24h::configuration::detail
