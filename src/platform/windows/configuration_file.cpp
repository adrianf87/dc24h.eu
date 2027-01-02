#include "../../configuration/internal.hpp"
#include "dc24h/platform/windows.hpp"

namespace dc24h::configuration::detail {

fs::path resolved_ini_path(const std::string& filename) {
    file_path_text(filename);
    std::error_code error;
    const auto path = fs::absolute(file_path(filename), error);
    if (error) { throw std::invalid_argument("Cannot resolve configuration file path"); }
    return path;
}

std::string read_file(const std::string& filename, bool allow_missing) {
    const auto path = resolved_ini_path(filename);
    if (allow_missing) {
        std::error_code error;
        if (fs::symlink_status(path, error).type() == fs::file_type::not_found) { return {}; }
    }
    auto data = windows::read_file(path_text_utf8(path), static_cast<DWORD>(max_file_bytes), false, true);
    if (!text::valid_configuration_text(data, text::ConfigurationText::file)) {
        throw std::invalid_argument("Configuration contains invalid UTF-8 or formatting characters");
    }
    return data;
}

LoadedIni load_ini(const std::string& filename, bool hublist_only) {
    const auto path = resolved_ini_path(filename);
    auto file_bytes = read_file(path_text_utf8(path));
    auto settings = parse_file_data(path, file_bytes, hublist_only);
    return {std::move(settings), std::move(file_bytes)};
}

} // namespace dc24h::configuration::detail
