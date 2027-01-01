#include "storage.hpp"

namespace dc24h::configuration::detail {

namespace {
[[noreturn]] void unsafe_file() { throw std::invalid_argument("Unsafe configuration storage"); }
void checked_regular(const struct stat& state, bool secret) {
    if (!S_ISREG(state.st_mode) || state.st_nlink != 1 || state.st_uid != ::geteuid() ||
        (state.st_mode & (secret ? 0077 : 0022)) != 0 || state.st_size < 0 ||
        static_cast<std::uintmax_t>(state.st_size) > max_file_bytes) { unsafe_file(); }
}
} // namespace

LockedConfig::LockedConfig(const std::string& filename)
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
FileBytes LockedConfig::primary() const { return load(leaf_, false); }
FileBytes LockedConfig::backup() const { return load(leaf_ + ".dc24h.bak", true); }
void LockedConfig::check_primary(const struct stat& expected) const {
    struct stat actual{};
    if (::fstatat(directory_.fd, leaf_.c_str(), &actual, AT_SYMLINK_NOFOLLOW) != 0 || !unchanged(expected, actual)) {
        throw StaleReview();
    }
}
void LockedConfig::persist_backup(std::string_view bytes) const { persist(leaf_ + ".dc24h.bak", bytes, 0600); }
void LockedConfig::persist_undo(std::string_view bytes) const { persist(leaf_ + ".dc24h.undo", bytes, 0600); }
void LockedConfig::persist_primary(std::string_view bytes, const struct stat& expected) const {
    persist(leaf_, bytes, expected.st_mode & 0777, &expected);
}

void persist_live_file(const std::string& filename, std::string_view bytes, std::string_view expected) {
    LockedConfig storage(filename);
    const auto current = storage.primary();
    if (current.text != expected) { throw StaleReview(); }
    storage.persist_primary(bytes, current.state);
}

FileBytes LockedConfig::load(const std::string& name, bool secret) const {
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
void LockedConfig::persist(const std::string& name, std::string_view bytes, mode_t mode,
                           const struct stat* expected) const {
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
        if (::fsync(fd.fd) != 0) { unsafe_file(); }
        if (expected) { check_primary(*expected); }
        if (::renameat(directory_.fd, temporary.c_str(), directory_.fd, name.c_str()) != 0) { unsafe_file(); }
        renamed = true;
        if (::fsync(directory_.fd) != 0) { throw WriteOutcomeUnknown(); }
    } catch (...) {
        if (!renamed) { (void)::unlinkat(directory_.fd, temporary.c_str(), 0); }
        throw;
    }
}

} // namespace dc24h::configuration::detail
