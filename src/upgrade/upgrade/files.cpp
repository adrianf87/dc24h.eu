#include "internal.hpp"

#include "../client.hpp"

#include <charconv>
#include <cstdlib>

namespace dc24h::upgrade {
namespace {
using namespace upgrade_detail;
using storage::FileDescriptor;

std::vector<fs::path> existing_paths(const Strings& paths) {
    std::vector<fs::path> result;
    for (const auto& value : paths) {
        if (present(value)) {
            auto path = canonical_path(value);
            check_parents(path, false);
            result.push_back(std::move(path));
        }
    }

    std::ifstream mounts("/proc/self/mountinfo");
    require(mounts.good(), "Cannot inspect mounted installation paths");
    for (std::string line; std::getline(mounts, line);) {
        std::istringstream fields(line);
        std::string value;
        for (int field = 0; field < 5; ++field) {
            require(static_cast<bool>(fields >> value), "Cannot read mount point");
        }
        for (auto index = value.find('\\'); index != value.npos; index = value.find('\\', index + 1)) {
            unsigned character{};
            require(index + 4 <= value.size(), "Invalid mount point escape");
            const auto digits = value.data() + index + 1;
            const auto [end, error] = std::from_chars(digits, digits + 3, character, 8);
            require(end == digits + 3 && error == std::errc{} && character > 0 && character <= 255,
                    "Invalid mount point escape");
            value.replace(index, 4, 1, static_cast<char>(character));
        }
        require(std::ranges::none_of(result, [&](const auto& root) { return inside(value, root); }),
                "Mounted installation path requires manual recovery: " + value);
    }
    require(!mounts.bad(), "Cannot inspect mounted installation paths");
    return result;
}

void tar(const std::string& action, const fs::path& archive, const Strings& extra = {},
         const InterruptionCheck& check = {}) {
    const FileDescriptor null(::open("/dev/null", O_RDONLY | O_CLOEXEC));
    Strings args{"/usr/bin/tar", "--acls", "--xattrs", "--numeric-owner", "-C", "/", action, archive.string()};
    if (action == "-xf") {
        args.insert(args.end(), {"--same-owner", "--same-permissions"});
    }
    args.insert(args.end(), extra.begin(), extra.end());
    run_command(std::move(args), null.get(), STDERR_FILENO, STDERR_FILENO,
                "Cannot process installation file snapshot", check);
}

void require_private_directory(const fs::path& directory) {
    struct stat status{};
    require(directory.is_absolute() && ::lstat(directory.c_str(), &status) == 0 &&
            S_ISDIR(status.st_mode) && status.st_uid == ::geteuid() && (status.st_mode & 0077) == 0,
            "Expected a private upgrade recovery directory");
}

void sync_directory(const fs::path& directory) {
    const FileDescriptor handle(::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    require(handle && sync_file(handle.get()), "Cannot sync installation recovery directory");
}

void sync_restored_files(const Strings& paths) {
    std::set<dev_t> synced;
    for (const auto& path : existing_paths(paths)) {
        const auto parent = path.parent_path();
        const FileDescriptor handle(::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        struct stat status{};
        require(handle && ::fstat(handle.get(), &status) == 0,
                "Cannot open restored installation filesystem: " + parent.string());
        if (synced.insert(status.st_dev).second) {
            int result;
            do {
                result = ::syncfs(handle.get());
            } while (result < 0 && errno == EINTR);
            require(result == 0, "Cannot sync restored installation filesystem: " + parent.string());
        }
    }
}
} // namespace

Json snapshot_files(const fs::path& folder, const Strings& paths, bool require_installation,
                    const InterruptionCheck& check) {
    require(::geteuid() == 0, "Installation snapshots require root");
    require_private_directory(folder);
    const auto existing = existing_paths(paths);
    require(!require_installation || (std::ranges::find(existing, fs::path("/opt/dc24h")) != existing.end() &&
            std::ranges::find(existing, fs::path("/etc/dc24h")) != existing.end()),
            "Existing managed installation is incomplete");
    const auto archive = folder / "files.tar";
    const FileDescriptor output(::open(archive.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    require(static_cast<bool>(output), "Cannot create private file snapshot");
    Strings names;
    if (existing.empty()) {
        names.push_back("--files-from=/dev/null");
    } else {
        names.push_back("--");
        for (const auto& path : existing) {
            names.push_back(path.relative_path().string());
        }
    }
    tar("-cf", archive, names, check);
    require(sync_file(output.get()), "Cannot sync file snapshot");
    tar("-df", archive, {}, check);
    sync_directory(folder);
    return Json::array({archive.string(), digest(archive)});
}

void restore_files(const fs::path& folder, const fs::path& archive, const std::string& expected, const Strings& paths) {
    require(::geteuid() == 0, "Installation rollback requires root");
    require_private_directory(folder);
    require(archive == folder / "files.tar" && digest(archive) == expected, "File backup checksum mismatch");
    const auto existing = existing_paths(paths);
    for (const auto& path : existing) {
        const auto parent = path.parent_path();
        auto staging = (parent / ".dc24h-failed-XXXXXX").string();
        require(::mkdtemp(staging.data()) != nullptr, "Cannot create installation quarantine directory");
        const auto target = fs::path(staging) / path.filename();
        try {
            sync_directory(parent);
            journal_quarantine(folder, target);
        } catch (...) {
            (void)::rmdir(staging.c_str());
            throw;
        }
        fs::rename(path, target);
        sync_directory(staging);
        sync_directory(parent);
    }
    tar("-xf", archive);
    tar("-df", archive);
    sync_restored_files(paths);
}
} // namespace dc24h::upgrade
