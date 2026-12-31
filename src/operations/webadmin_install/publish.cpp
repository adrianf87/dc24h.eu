#include "install.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <fstream>
#include <iostream>
#include <map>
#include <regex>
#include <system_error>

#include <fcntl.h>
#include <openssl/rand.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace dc24h::webadmin_install {

bool asset_name(const std::string& name);

namespace {

[[noreturn]] void io_error(std::string_view action, const fs::path& path) {
    throw std::system_error(errno, std::generic_category(), std::string(action) + " " + path.string());
}

class File {
public:
    File(const fs::path& path, int flags) : fd_(::open(path.c_str(), flags | O_CLOEXEC)) {
        if (fd_ == -1) {
            io_error("open", path);
        }
    }
    File(const File&) = delete;
    File& operator=(const File&) = delete;
    ~File() { ::close(fd_); }
    int get() const { return fd_; }

private:
    int fd_;
};

void sync_path(const fs::path& path, bool directory = false) {
    const File file(path, O_RDONLY | (directory ? O_DIRECTORY : O_NOFOLLOW));
    if (::fsync(file.get()) != 0) {
        io_error("sync", path);
    }
}

void ensure_directory(const fs::path& path) {
    if (!fs::is_directory(path)) {
        ensure_directory(path.parent_path());
        if (::mkdir(path.c_str(), 0755) != 0 && (errno != EEXIST || !fs::is_directory(path))) {
            io_error("create", path);
        }
        sync_path(path.parent_path(), true);
    }
}

void write_text(const fs::path& path, std::string_view text) {
    std::ofstream out(path);
    out.exceptions(std::ios::failbit | std::ios::badbit);
    out << text;
    out.close();
}

std::string read_text(const fs::path& path) {
    std::ifstream in(path);
    if (!in) {
        throw std::runtime_error("cannot read " + path.string());
    }
    return {std::istreambuf_iterator<char>(in), {}};
}

Json installed_release(const fs::path& path) {
    try {
        return verify_tree(path, true);
    } catch (const std::runtime_error&) {
        return nullptr;
    } catch (const Json::exception&) {
        return nullptr;
    }
}

bool order_less(std::string_view lhs, std::string_view rhs) {
    return lhs.size() == rhs.size() ? lhs < rhs : lhs.size() < rhs.size();
}

std::string backup_order(const fs::path& work, const struct stat& info) {
    const auto marker = work / "publication-order";
    const auto status = fs::symlink_status(marker);
    if (!fs::exists(status)) {
        using namespace std::chrono;
        const auto timestamp = seconds(info.st_mtim.tv_sec) + nanoseconds(info.st_mtim.tv_nsec);
        return std::to_string(std::max(timestamp.count(), decltype(timestamp.count())(0)));
    }
    if (!fs::is_regular_file(status)) {
        throw std::runtime_error("the WebAdmin publication order must be a regular file");
    }
    auto value = read_text(marker);
    static const std::regex decimal("[0-9]{1,30}\n");
    if (!std::regex_match(value, decimal)) {
        throw std::runtime_error("invalid WebAdmin publication order");
    }
    value.pop_back();
    const auto first = value.find_first_not_of('0');
    return first == value.npos ? "0" : value.substr(first);
}

std::string next_order(const std::vector<Backup>& backups) {
    using namespace std::chrono;
    auto order = std::to_string(duration_cast<nanoseconds>(system_clock::now().time_since_epoch()).count());
    if (backups.empty() || order_less(backups.front().order, order)) {
        return order;
    }
    order = backups.front().order;
    for (auto digit = order.rbegin(); digit != order.rend(); ++digit) {
        if (*digit != '9') {
            ++*digit;
            return order;
        }
        *digit = '0';
    }
    if (order.size() == 30) {
        throw std::runtime_error("WebAdmin publication order exhausted");
    }
    return "1" + order;
}

fs::path create_workspace(const fs::path& parent) {
    constexpr std::string_view hex = "0123456789abcdef";
    for (;;) {
        std::array<unsigned char, 4> random;
        if (RAND_bytes(random.data(), static_cast<int>(random.size())) != 1) {
            throw std::runtime_error("cannot generate a WebAdmin staging directory name");
        }
        std::string name = ".webadmin-publish-";
        for (const auto byte : random) {
            name += hex[byte >> 4];
            name += hex[byte & 15];
        }
        auto path = parent / name;
        if (::mkdir(path.c_str(), 0700) == 0) {
            return path;
        }
        if (errno != EEXIST) {
            io_error("create", path);
        }
    }
}

constexpr unsigned backup_limit = 2;

struct Asset {
    Json digest;
    fs::path source;
};

std::map<std::string, Asset> retained_assets(const fs::path& destination, const Json& prior,
                                             const std::vector<Backup>& backups, const Json& release) {
    const auto& current = release.at("files");
    std::map<std::string, Asset> keep;
    std::vector<Json> generations;
    const auto retain = [&](const fs::path& tree, const Json& version) {
        if (version.is_null()) {
            return;
        }
        const auto& files = version.at("files");
        if (files == current || std::ranges::find(generations, files) != generations.end()) {
            return;
        }
        for (const auto& [name, digest] : files.items()) {
            if (!asset_name(name)) {
                continue;
            }
            const auto previous = keep.find(name);
            if ((current.contains(name) && current.at(name) != digest) ||
                (previous != keep.end() && previous->second.digest != digest)) {
                throw std::runtime_error("WebAdmin asset name was reused for different content: " + name);
            }
            if (!current.contains(name)) {
                keep.try_emplace(name, Asset{digest, tree / name});
            }
        }
        generations.push_back(files);
    };

    retain(destination, prior);
    for (const auto& backup : backups) {
        retain(backup.directory / "webadmin", backup.release);
        if (generations.size() == backup_limit) {
            break;
        }
    }
    return keep;
}

void prune_backups(const fs::path& parent, const Json& active) {
    auto snapshots = inspect_backups(parent);
    std::vector<Json> releases{active};
    unsigned unverified = 0;
    for (const auto& backup : snapshots.backups) {
        if (backup.release.is_null()) {
            if (++unverified > 1) {
                snapshots.abandoned.push_back(backup.directory);
            }
            continue;
        }
        if (releases.size() == backup_limit + 1 || std::ranges::find(releases, backup.release) != releases.end()) {
            snapshots.abandoned.push_back(backup.directory);
        } else {
            releases.push_back(backup.release);
        }
    }
    for (const auto& path : snapshots.abandoned) {
        fs::remove_all(path);
    }
    sync_path(parent, true);
}

constexpr auto public_file = fs::perms::owner_read | fs::perms::owner_write |
    fs::perms::group_read | fs::perms::others_read;
constexpr auto public_directory = public_file | fs::perms::owner_exec |
    fs::perms::group_exec | fs::perms::others_exec;

void copy_asset(const fs::path& from, const fs::path& to) {
    fs::copy_file(from, to);
    fs::permissions(to, public_file);
}

void sync(const fs::path& path, SyncPoint point, const BeforeSync& hook, bool directory = false) {
    if (hook) {
        hook(point);
    }
    sync_path(path, directory);
}

} // namespace

Snapshots inspect_backups(const fs::path& parent) {
    static const std::regex workspace(R"(\.webadmin-(publish-)?[a-z0-9_]{8})");
    Snapshots result;
    for (const auto& entry : fs::directory_iterator(parent)) {
        const auto work = entry.path();
        const auto name = work.filename().string();
        std::smatch match;
        if (!std::regex_match(name, match, workspace)) {
            continue;
        }
        struct stat info{};
        if (::lstat(work.c_str(), &info) != 0) {
            io_error("inspect", work);
        }
        if (!S_ISDIR(info.st_mode) || (info.st_mode & 0777) != 0700 || info.st_uid != ::geteuid()) {
            continue;
        }
        const auto snapshot = work / "webadmin";
        if (match[1].matched) {
            const auto marker = work / "candidate-inode";
            struct stat staged{};
            if (!fs::is_regular_file(fs::symlink_status(marker)) || ::lstat(snapshot.c_str(), &staged) != 0 ||
                read_text(marker) == std::to_string(staged.st_ino)) {
                result.abandoned.push_back(work);
                continue;
            }
        } else if (!fs::is_directory(fs::symlink_status(snapshot)) ||
                   std::distance(fs::directory_iterator(work), fs::directory_iterator{}) != 1) {
            continue;
        }
        result.backups.push_back({work, installed_release(snapshot), backup_order(work, info)});
    }
    std::ranges::sort(result.backups, [](const Backup& lhs, const Backup& rhs) {
        return lhs.order == rhs.order ? lhs.directory > rhs.directory : order_less(rhs.order, lhs.order);
    });
    return result;
}

void publish(const fs::path& dist, const Json& release, const fs::path& destination, const BeforeSync& hook) {
    const auto parent = destination.parent_path();
    ensure_directory(parent);
    const File lock(parent, O_RDONLY | O_DIRECTORY);
    while (::flock(lock.get(), LOCK_EX) != 0) {
        if (errno != EINTR) {
            io_error("lock", parent);
        }
    }
    const auto status = fs::symlink_status(destination);
    const bool previous = fs::exists(status);
    if (previous && !fs::is_directory(status)) {
        throw std::runtime_error("the WebAdmin install destination must be a real directory");
    }
    const auto prior = previous ? installed_release(destination) : Json();
    const auto backups = inspect_backups(parent).backups;
    if (prior == release) {
        // The previous attempt may have returned after an exchange whose parents still needed syncing.
        for (const auto& backup : backups) {
            sync_path(backup.directory, true);
        }
        sync_path(parent, true);
        prune_backups(parent, release);
        return;
    }

    const auto keep = retained_assets(destination, prior, backups, release);
    const auto order = next_order(backups);
    const auto work = create_workspace(parent);
    const auto staged = work / "webadmin";
    bool exchanged = false;
    try {
        fs::create_directories(staged / "assets");
        fs::permissions(staged, public_directory);
        fs::permissions(staged / "assets", public_directory);
        copy_asset(dist / manifest, staged / manifest);
        for (const auto& [name, digest] : release.at("files").items()) {
            copy_asset(dist / name, staged / name);
        }
        if (!keep.empty()) {
            auto inventory = Json::object();
            for (const auto& [name, asset] : keep) {
                copy_asset(asset.source, staged / name);
                inventory[name] = asset.digest;
            }
            write_text(staged / retained_inventory, inventory.dump());
            fs::permissions(staged / retained_inventory, public_file);
        }
        if (verify_tree(staged, true) != release) {
            throw std::runtime_error("the WebAdmin build changed while staging");
        }
        struct stat info{};
        if (::stat(staged.c_str(), &info) != 0) {
            io_error("inspect", staged);
        }
        const auto marker = work / "candidate-inode";
        const auto order_marker = work / "publication-order";
        write_text(marker, std::to_string(info.st_ino));
        write_text(order_marker, order + "\n");
        fs::permissions(order_marker, fs::perms::owner_read | fs::perms::owner_write);
        sync(marker, SyncPoint::staged_file, hook);
        sync(order_marker, SyncPoint::staged_file, hook);
        for (const auto& entry : fs::recursive_directory_iterator(staged)) {
            if (entry.is_regular_file()) {
                sync(entry.path(), SyncPoint::staged_file, hook);
            }
        }
        sync_path(staged / "assets", true);
        sync_path(staged, true);
        sync_path(work, true);
        sync(parent, SyncPoint::before_rename, hook, true);
        if (previous) {
            if (::renameat2(AT_FDCWD, staged.c_str(), AT_FDCWD, destination.c_str(), RENAME_EXCHANGE) != 0) {
                io_error("exchange", destination);
            }
            exchanged = true;
        } else {
            fs::rename(staged, destination);
        }
        sync_path(work, true);
        sync(parent, SyncPoint::after_rename, hook, true);
        if (exchanged) {
            std::cout << "Previous WebAdmin preserved under " << staged.string() << '\n' << std::flush;
        }
    } catch (...) {
        if (!exchanged) {
            std::error_code ignored;
            fs::remove_all(work, ignored);
        }
        throw;
    }
    if (!exchanged) {
        fs::remove_all(work);
    }
    prune_backups(parent, release);
}

} // namespace dc24h::webadmin_install
