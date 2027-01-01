#include "install_host.hpp"
#include "dc24h/storage/private_input.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <memory>
#include <pwd.h>
#include <sstream>
#include <sys/file.h>
#include <sys/wait.h>
#include <thread>

namespace dc24h::installer {
namespace {
using storage::FileDescriptor;
using namespace std::chrono_literals;

volatile std::sig_atomic_t interruption = 0;
bool recovering = false;

void interrupt(int) {
    interruption = 1;
}

class AnonymousStream {
public:
    explicit AnonymousStream(bool open) : file_(open ? ::tmpfile() : nullptr) {
        require(!open || (file_ && ::fcntl(fd(), F_SETFD, FD_CLOEXEC) == 0),
                "Cannot open private installer command stream");
    }

    int fd() const { return file_ ? ::fileno(file_.get()) : -1; }

    std::string read() const {
        if (!file_) {
            return {};
        }
        require(::lseek(fd(), 0, SEEK_SET) == 0, "Cannot rewind installer command output");
        std::string result;
        std::array<char, 8192> buffer{};
        for (;;) {
            const auto count = ::read(fd(), buffer.data(), buffer.size());
            if (count < 0 && errno == EINTR) {
                continue;
            }
            require(count >= 0, "Cannot read installer command output");
            if (count == 0) {
                return result;
            }
            result.append(buffer.data(), static_cast<std::size_t>(count));
            require(result.size() <= 64 * 1024 * 1024, "Installer command output exceeds 64 MiB");
        }
    }

private:
    struct Close {
        void operator()(std::FILE* file) const { (void)std::fclose(file); }
    };
    std::unique_ptr<std::FILE, Close> file_;
};

fs::path executable(const std::string& name, std::string_view path) {
    if (name.starts_with('/')) {
        return name;
    }
    require(!name.empty() && name.find('/') == name.npos, "Invalid installer command");
    while (!path.empty()) {
        const auto end = path.find(':');
        auto candidate = fs::path(path.substr(0, end)) / name;
        if (candidate.is_absolute() && ::access(candidate.c_str(), X_OK) == 0 &&
            fs::is_regular_file(candidate)) {
            return candidate;
        }
        if (end == path.npos) {
            break;
        }
        path.remove_prefix(end + 1);
    }
    return {};
}

} // namespace

std::string_view trim(std::string_view value) {
    const auto first = value.find_first_not_of(" \t\r\n\v\f");
    return first == value.npos ? std::string_view{} :
        value.substr(first, value.find_last_not_of(" \t\r\n\v\f") - first + 1);
}

std::string lowercase(std::string value) {
    std::ranges::transform(value, value.begin(), [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    });
    return value;
}

std::string read_file(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    require(input.good(), "Cannot read " + path.string());
    std::string result{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    require(!input.bad(), "Cannot read " + path.string());
    return result;
}

Json read_json(std::string_view contents) {
    auto parsed = Json::parse(contents, nullptr, false);
    require(!parsed.is_discarded(), "Invalid installer JSON");
    return parsed;
}

bool exists_entry(const fs::path& path) {
    return fs::exists(fs::symlink_status(path));
}

std::optional<std::string> read_owned(const fs::path& path, mode_t mode, uid_t uid, gid_t gid) {
    const FileDescriptor fd(::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    if (!fd && errno == ENOENT) {
        return std::nullopt;
    }
    struct stat status{};
    require(fd && ::fstat(fd.get(), &status) == 0 && S_ISREG(status.st_mode) && status.st_nlink == 1 &&
            status.st_uid == uid && status.st_gid == gid && (status.st_mode & 07777U) == mode &&
            status.st_size <= 65536, "Unexpected ownership or permissions on " + path.string());
    std::string result;
    std::array<char, 8192> buffer{};
    for (;;) {
        const auto count = ::read(fd.get(), buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        require(count >= 0, "Cannot read " + path.string());
        if (count == 0) {
            return result;
        }
        result.append(buffer.data(), static_cast<std::size_t>(count));
        require(result.size() <= 65536, "Installer file exceeds 64 KiB: " + path.string());
    }
}

void sync_directory(const fs::path& path) {
    const FileDescriptor fd(::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    require(fd && ::fsync(fd.get()) == 0, "Cannot sync directory " + path.string());
}

void publish(const fs::path& path, std::string_view contents, mode_t mode, uid_t uid, gid_t gid, bool replace) {
    const auto existing = read_owned(path, mode, uid, gid);
    if (existing && *existing == contents) {
        return;
    }
    require(!existing || replace, "Existing file differs from the installation plan: " + path.string());
    auto temporary = (path.parent_path() / ".dc24h-install-XXXXXX").string();
    const FileDescriptor fd(::mkostemp(temporary.data(), O_CLOEXEC));
    require(static_cast<bool>(fd), "Cannot stage " + path.string());
    try {
        storage::write_new_file(fd, contents);
        require(::fchown(fd.get(), uid, gid) == 0 && ::fchmod(fd.get(), mode) == 0 && ::fsync(fd.get()) == 0,
                "Cannot set ownership or sync " + path.string());
        if (existing) {
            require(read_owned(path, mode, uid, gid) == existing && ::rename(temporary.c_str(), path.c_str()) == 0,
                    "Installed file changed during replacement: " + path.string());
        } else {
            require(::link(temporary.c_str(), path.c_str()) == 0, "Cannot publish " + path.string());
            // link leaves the staging name in place. rename consumes it.
            require(::unlink(temporary.c_str()) == 0, "Cannot remove installer temporary file");
        }
    } catch (...) {
        (void)::unlink(temporary.c_str());
        throw;
    }
    sync_directory(path.parent_path());
}

void ensure_directory(const fs::path& path, mode_t mode, uid_t uid, gid_t gid) {
    if (::mkdir(path.c_str(), mode) == 0) {
        require(::chown(path.c_str(), uid, gid) == 0 && ::chmod(path.c_str(), mode) == 0,
                "Cannot set directory permissions on " + path.string());
    } else {
        require(errno == EEXIST, "Cannot create " + path.string());
    }
    struct stat status{};
    require(::lstat(path.c_str(), &status) == 0 && S_ISDIR(status.st_mode) &&
            status.st_uid == uid && status.st_gid == gid && (status.st_mode & 07777U) == mode,
            "Unexpected ownership or permissions on " + path.string());
}

void ensure_backup_directory() {
    ensure_directory(backup_directory, 0700);
    sync_directory(backup_directory.parent_path());
}

fs::path make_private_directory(const fs::path& parent, std::string_view prefix) {
    auto name = (parent / (std::string(prefix) + "XXXXXX")).string();
    require(::mkdtemp(name.data()) != nullptr, "Cannot create private workspace in " + parent.string());
    return name;
}

WorkDirectory::WorkDirectory(const fs::path& parent, std::string_view prefix)
    : path(make_private_directory(parent, prefix)) {}

WorkDirectory::~WorkDirectory() {
    std::error_code error;
    fs::remove_all(path, error);
}

InstallLock::InstallLock()
    : descriptor_(::open("/run/dc24h-install.lock",
        O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600)) {
    struct stat status{};
    require(descriptor_ && ::fstat(descriptor_.get(), &status) == 0 && S_ISREG(status.st_mode) &&
            (status.st_mode & 07777U) == 0600 && status.st_uid == 0 && status.st_nlink == 1,
            "Unsafe installer lock");
    require(::flock(descriptor_.get(), LOCK_EX | LOCK_NB) == 0, "Another dc24h installer is running.");
}

std::string private_token() {
    std::array<unsigned char, 32> data{};
    require(::RAND_bytes(data.data(), static_cast<int>(data.size())) == 1, "Cannot generate installer credentials");
    std::string result;
    for (const auto byte : data) {
        constexpr std::string_view hex = "0123456789abcdef";
        result += hex[byte >> 4U];
        result += hex[byte & 0x0fU];
    }
    return result;
}

std::string utc_timestamp(const char* format) {
    const auto now = std::time(nullptr);
    std::tm utc{};
    std::array<char, 64> result{};
    require(::gmtime_r(&now, &utc) && std::strftime(result.data(), result.size(), format, &utc) > 0,
            "Cannot format installer timestamp");
    return result.data();
}

void handle_install_signals() {
    struct sigaction action{};
    action.sa_handler = interrupt;
    ::sigemptyset(&action.sa_mask);
    require(::sigaction(SIGINT, &action, nullptr) == 0 && ::sigaction(SIGTERM, &action, nullptr) == 0,
            "Cannot set installer interruption handler");
}

void check_interrupted() {
    require(!interruption || recovering, "Installation interrupted.");
}

void recover_from_interrupt() {
    // Rollback runs to completion even after the deployment has been interrupted.
    recovering = true;
}

CommandResult execute_command(Strings args, const CommandOptions& options) {
    check_interrupted();
    require(!args.empty(), "Missing installer command");
    const auto program = executable(args.front(), options.path);
    if (program.empty()) {
        return {127, {}};
    }
    const FileDescriptor null(::open("/dev/null", O_RDWR | O_CLOEXEC));
    require(static_cast<bool>(null), "Cannot open /dev/null");
    const auto input = options.input.empty() ? FileDescriptor{} : storage::private_input(options.input);
    const AnonymousStream output(options.capture);
    auto path = "PATH=" + options.path;
    char locale[] = "LANG=C.UTF-8";
    std::array<char*, 3> environment{path.data(), locale, nullptr};
    std::vector<char*> argv;
    for (auto& arg : args) {
        require(arg.find('\0') == arg.npos, "Invalid installer command argument");
        argv.push_back(arg.data());
    }
    argv.push_back(nullptr);

    const auto pid = ::fork();
    require(pid >= 0, "Cannot launch installer command");
    if (pid == 0) {
        // Keep a foreground command group local to this operation, so an
        // interrupted build or SMTP check cannot leave background children.
        if (::setpgid(0, 0) != 0 ||
            ::dup2(input ? input.get() : null.get(), STDIN_FILENO) < 0 ||
            ((options.capture || options.quiet) && ::dup2(options.capture ? output.fd() : null.get(), STDOUT_FILENO) < 0) ||
            (options.quiet && ::dup2(null.get(), STDERR_FILENO) < 0) ||
            (!options.cwd.empty() && ::chdir(options.cwd.c_str()) != 0)) {
            ::_exit(126);
        }
        if (options.umask) {
            ::umask(*options.umask);
        }
        ::execve(program.c_str(), argv.data(), environment.data());
        ::_exit(127);
    }
    (void)::setpgid(pid, pid);

    int status{};
    const auto deadline = std::chrono::steady_clock::now() + options.timeout;
    for (;;) {
        const auto result = ::waitpid(pid, &status, WNOHANG);
        if (result == pid) {
            break;
        }
        require(result == 0 || errno == EINTR, "Cannot wait for installer command");
        const bool expired = options.timeout.count() > 0 && std::chrono::steady_clock::now() >= deadline;
        if (expired || (options.interruptible && interruption && !recovering)) {
            (void)::kill(-pid, SIGKILL);
            (void)::kill(pid, SIGKILL);
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            check_interrupted();
            return {124, {}};
        }
        std::this_thread::sleep_for(10ms);
    }
    check_interrupted();
    return {WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status), output.read()};
}

std::string run(Strings args, const CommandOptions& options) {
    const auto name = fs::path(args.front()).filename().string();
    const auto result = execute_command(std::move(args), options);
    require(result.status == 0, "Installation failed while running " + name +
        " (exit " + std::to_string(result.status) + ").");
    return result.output;
}

std::string capture(Strings args) {
    CommandOptions options;
    options.capture = true;
    return run(std::move(args), options);
}

bool has_tool(std::string_view name) {
    return !executable(std::string(name), CommandOptions{}.path).empty();
}

void require_install_host(std::string_view root_message) {
    require(::geteuid() == 0, root_message);
    std::istringstream release(read_file("/etc/os-release"));
    for (std::string line; std::getline(release, line);) {
        if (line == "ID=debian" || line == "ID=ubuntu" || line == "ID=\"debian\"" || line == "ID=\"ubuntu\"") {
            return;
        }
    }
    throw upgrade::Error("The installer requires Debian or Ubuntu with systemd.");
}

bool bullseye_host() {
    std::istringstream release(read_file("/etc/os-release"));
    bool debian = false;
    bool version_11 = false;
    for (std::string line; std::getline(release, line);) {
        debian |= line == "ID=debian" || line == "ID=\"debian\"";
        version_11 |= line == "VERSION_ID=11" || line == "VERSION_ID=\"11\"";
    }
    return debian && version_11;
}

bool package_installed(const std::string& package) {
    CommandOptions options;
    options.capture = options.quiet = true;
    const auto result = execute_command({"dpkg-query", "-W", "-f=${db:Status-Status}", package}, options);
    return result.status == 0 && result.output == "installed";
}

Strings missing_packages(std::optional<bool> auto_install) {
    Strings dependencies{"build-essential", "libgcrypt20-dev", "libutf8proc-dev", "libmariadb-dev",
        "libcurl4-openssl-dev", "libmaxminddb-dev", "libarchive-dev", "zlib1g-dev",
        "msmtp", "ca-certificates", "openssl", "iproute2"};
    if (bullseye_host()) {
        dependencies.insert(dependencies.end(), {"clang-19", "libc++-19-dev", "libc++abi-19-dev"});
    } else {
        dependencies.insert(dependencies.end(), {"cmake", "libssl-dev", "nlohmann-json3-dev"});
    }
    const std::vector<std::pair<std::string, Strings>> groups{
        {"Apache2", {"apache2"}},
        {"MariaDB", {"mariadb-server", "mariadb-client"}},
        {"Build and runtime dependencies", std::move(dependencies)}
    };
    Strings approved;
    for (const auto& [group, packages] : groups) {
        Strings missing;
        std::ranges::remove_copy_if(packages, std::back_inserter(missing), package_installed);
        if (missing.empty()) {
            continue;
        }
        std::cout << "Missing packages for " << group;
        for (const auto& name : missing) {
            std::cout << ' ' << name;
        }
        std::cout << '\n';
        require(auto_install ? *auto_install : confirm("Install these packages"), "Required packages were declined.");
        approved.insert(approved.end(), missing.begin(), missing.end());
    }
    return approved;
}

void install_packages(const Strings& packages) {
    if (!packages.empty()) {
        CommandOptions options;
        options.umask = 0022;
        run({"apt-get", "update"}, options);
        Strings args{"apt-get", "install", "-y", "--no-install-recommends"};
        args.insert(args.end(), packages.begin(), packages.end());
        run(std::move(args), options);
    }
}

bool node_directory_valid(std::string_view path) {
    const fs::path directory(path);
    return directory.is_absolute() && fs::is_regular_file(directory / "bin/node") &&
        fs::is_regular_file(directory / "bin/npm");
}

std::string default_node_dir() {
    CommandOptions options;
    options.capture = options.quiet = true;
    for (const auto* path : {"/opt/node24-release", "/usr"}) {
        if (node_directory_valid(path)) {
            const auto result = execute_command({std::string(path) + "/bin/node", "--version"}, options);
            if (result.status == 0 && result.output.starts_with("v24.")) {
                return path;
            }
        }
    }
    return "/opt/node24-release";
}

void validate_node(const fs::path& node_directory) {
    require(capture({(node_directory / "bin/node").string(), "--version"}).starts_with("v24."),
            "Node.js 24 LTS with npm is required.");
}

std::string detected_cpus() {
    return std::string(trim(capture({"nproc"})));
}

std::string ask(std::string_view label, const std::function<bool(std::string_view)>& valid,
                std::optional<std::string> fallback) {
    for (;;) {
        std::cout << label;
        if (fallback) {
            std::cout << " [" << *fallback << ']';
        }
        std::cout << ": " << std::flush;
        std::string input;
        const bool read = static_cast<bool>(std::getline(std::cin, input));
        check_interrupted();
        require(read, "Installation interrupted.");
        const auto remaining = trim(input);
        auto value = remaining.empty() && fallback ? *fallback : std::string(remaining);
        if (valid(value)) {
            return value;
        }
        std::cout << "Invalid value. Try again.\n";
    }
}

bool confirm(std::string_view label, bool fallback) {
    return lowercase(ask(label, [](std::string_view value) {
        return value == "y" || value == "Y" || value == "n" || value == "N";
    }, fallback ? "Y" : "N")) == "y";
}

std::pair<uid_t, gid_t> hub_identity() {
    const auto* entry = ::getpwnam("dc24h-stage3");
    require(entry && entry->pw_uid != 0 && entry->pw_gid != 0, "A dedicated non-root hub identity is required.");
    return {entry->pw_uid, entry->pw_gid};
}
} // namespace dc24h::installer
