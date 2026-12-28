#include "beta_private_files.hpp"

#include <cerrno>
#include <fcntl.h>
#include <set>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace beta_test {
namespace {

void check_name(const fs::path& name) {
    require(name.has_filename() && name == name.filename() && name != "." && name != "..",
            "Invalid private file name");
}

bool exists_at(int fd, const fs::path& name) {
    struct stat info{};
    if (::fstatat(fd, name.c_str(), &info, AT_SYMLINK_NOFOLLOW) == 0) {
        return true;
    }
    require(errno == ENOENT, "Could not check private file");
    return false;
}

std::string token_data(int directory, const fs::path& file) {
    const auto value = read_private(directory, file, 65);
    require(value.size() == 65 && value.back() == '\n' && hex_string(std::string_view(value).substr(0, 64), 64),
            "Invalid local API token encoding");
    return value;
}

void sync_directory(int fd) {
    require(::fsync(fd) == 0, "Could not sync private directory");
}

} // namespace

Fd open_private_directory(const fs::path& path) {
    require(path.is_absolute(), "Absolute private directory required");
    constexpr int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    Fd fd(::open("/", flags));
    for (const auto& element : path.relative_path()) {
        require(element != "..", "Noncanonical private directory");
        if (!element.empty() && element != ".") {
            fd = Fd(::openat(fd.get(), element.c_str(), flags));
            require(fd.get() >= 0, "Unsafe private directory path");
        }
    }
    struct stat state{};
    require(::fstat(fd.get(), &state) == 0 && state.st_uid == ::geteuid() && !(state.st_mode & 0077),
            "Unsafe private directory");
    return fd;
}

void private_directory(const fs::path& path) {
    require(::mkdir(path.c_str(), 0700) == 0, "Cannot create private fixture directory");
}

std::string read_private(int directory, const fs::path& filename, std::size_t maximum, bool allow_empty,
                         const std::function<void()>& after_read) {
    check_name(filename);
    const Fd fd(::openat(directory, filename.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    return read_open_private(fd, directory, filename, maximum, allow_empty, after_read);
}

std::string read_open_private(const Fd& fd, int directory, const fs::path& filename, std::size_t maximum,
                              bool allow_empty, const std::function<void()>& after_read) {
    check_name(filename);
    struct stat before{};
    require(::fstat(fd.get(), &before) == 0 && S_ISREG(before.st_mode) && before.st_uid == ::geteuid() &&
            before.st_nlink == 1 && !(before.st_mode & 0077) && (before.st_size > 0 || allow_empty) &&
            static_cast<std::uintmax_t>(before.st_size) <= maximum, "Unsafe private source file");
    const auto read_exact = [&] {
        std::string result(static_cast<std::size_t>(before.st_size), '\0');
        std::size_t offset = 0;
        while (offset != result.size()) {
            const auto received = ::pread(fd.get(), result.data() + offset, result.size() - offset,
                                          static_cast<off_t>(offset));
            if (received < 0 && errno == EINTR) {
                continue;
            }
            require(received > 0, "Truncated private source");
            offset += static_cast<std::size_t>(received);
        }
        return result;
    };
    auto result = read_exact();
    if (after_read) {
        after_read();
    }
    require(result == read_exact(), "Private source contents changed while reading");
    struct stat after{};
    require(::fstatat(directory, filename.c_str(), &after, AT_SYMLINK_NOFOLLOW) == 0 &&
            before.st_dev == after.st_dev && before.st_ino == after.st_ino && before.st_size == after.st_size &&
            before.st_mode == after.st_mode && before.st_uid == after.st_uid && before.st_nlink == after.st_nlink &&
            before.st_ctim.tv_sec == after.st_ctim.tv_sec && before.st_ctim.tv_nsec == after.st_ctim.tv_nsec,
            "Private source identity changed while reading");
    return result;
}

void create_private(int directory, const fs::path& filename, std::string_view contents) {
    check_name(filename);
    const Fd file(::openat(directory, filename.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    require(file.get() >= 0, "Cannot exclusively create private file");
    try {
        write_all(file.get(), contents);
        require(::fsync(file.get()) == 0, "Could not sync private file");
    } catch (...) {
        ::unlinkat(directory, filename.c_str(), 0);
        throw;
    }
}

const Json& limiter_buckets(const Json& document) {
    const auto& schema = member(document, "schema");
    const auto& buckets = member(document, "buckets");
    require(document.is_object() && document.size() == 2 && schema.is_number_integer() && schema == 1 &&
            buckets.is_array() && buckets.size() <= 256, "Invalid private rate-limit catalog");
    std::set<std::string> keys;
    for (const auto& row : buckets) {
        const auto& key = member(row, "key");
        const auto& count = member(row, "count");
        const auto& starts = member(row, "starts");
        require(row.is_object() && row.size() == 3 && key.is_string() && hex_string(key.get<std::string>(), 64) &&
                keys.insert(key.get<std::string>()).second && count.is_number_integer() && count >= 1 &&
                count <= 1000000 && starts.is_number_integer() && starts >= 0 && starts <= 9007199254740991LL,
                "Invalid private rate-limit catalog");
    }
    return buckets;
}

std::string rotate_token(std::string_view action, const fs::path& token, const fs::path& candidate,
                         const fs::path& backup, const fs::path& limiter, std::int64_t now) {
    const auto parent = token.parent_path();
    require(token.is_absolute() && candidate.parent_path() == parent && backup.parent_path() == parent &&
            limiter.is_absolute() && std::set<fs::path>{token, candidate, backup, limiter}.size() == 4 &&
            now >= 0, "Absolute, distinct token paths and a valid rotation time required");
    for (const auto& path : {token, candidate, backup, limiter}) {
        check_name(path.filename());
    }
    const auto root = open_private_directory(parent);
    const int fd = root.get();
    require(::flock(fd, LOCK_EX | LOCK_NB) == 0, "Another offline rotation is active");
    const auto limiter_root = open_private_directory(limiter.parent_path());
    const auto old = token_data(fd, token.filename());
    const auto catalog = Json::parse(read_private(limiter_root.get(), limiter.filename(), 65536));
    for (const auto& row : limiter_buckets(catalog)) {
        const auto starts = row.at("starts").get<std::int64_t>();
        require(now >= starts && now - starts > 60000, "Active/uncertain login budgets: wait offline before rotating");
    }
    const auto pending = candidate.filename();
    const auto prior = backup.filename();
    const auto active = token.filename();
    if (action == "prepare") {
        require(!exists_at(fd, pending) && !exists_at(fd, prior), "Unfinished rotation must be resolved first");
        const auto next = random_token() + '\n';
        require(next != old, "Token must change");
        create_private(fd, pending, next);
        sync_directory(fd);
        return "staged";
    }
    if (action == "commit") {
        const auto next = token_data(fd, pending);
        require(next != old && !exists_at(fd, prior), "Unusable candidate or existing recovery backup");
        create_private(fd, prior, old);
        sync_directory(fd);
        if (::renameat(fd, pending.c_str(), fd, active.c_str()) != 0) {
            ::unlinkat(fd, prior.c_str(), 0);
            sync_directory(fd);
            throw std::runtime_error("Token cutover failed");
        }
        sync_directory(fd);
        require(token_data(fd, active) == next && token_data(fd, prior) == old, "Token cutover integrity failed");
        return "committed";
    }
    if (action == "rollback") {
        const auto previous = token_data(fd, prior);
        require(previous != old && !exists_at(fd, pending), "No distinct prior token or unresolved candidate");
        require(::renameat(fd, prior.c_str(), fd, active.c_str()) == 0, "Token rollback failed");
        sync_directory(fd);
        require(token_data(fd, active) == previous, "Token rollback integrity failed");
        return "rolled_back";
    }
    throw std::runtime_error("Unknown offline rotation action");
}

} // namespace beta_test
