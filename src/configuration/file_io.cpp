#include "internal.hpp"

namespace dc24h::configuration::detail {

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
std::string read_file(const std::string& filename, bool allow_missing) {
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

bool unchanged(const struct stat& a, const struct stat& b) noexcept {
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_size == b.st_size &&
        a.st_mode == b.st_mode && a.st_uid == b.st_uid &&
        a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec &&
        a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}

} // namespace dc24h::configuration::detail
