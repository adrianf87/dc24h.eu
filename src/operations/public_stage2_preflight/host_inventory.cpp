#include "internal.hpp"

namespace dc24h::stage2::preflight_detail {

std::string trim(std::string_view value) {
    constexpr std::string_view whitespace = " \t\r\n";
    const auto first = value.find_first_not_of(whitespace);
    return first == value.npos ? std::string{} : std::string(value.substr(first, value.find_last_not_of(whitespace) - first + 1));
}

std::optional<std::string> read_text(const fs::path& path) {
    std::ifstream input(path);
    if (!input) {
        return std::nullopt;
    }
    std::string bytes;
    std::array<char, 4096> chunk{};
    do {
        input.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        bytes.append(chunk.data(), static_cast<std::size_t>(input.gcount()));
    } while (input);
    return input.eof() && !input.bad() ? std::optional(std::move(bytes)) : std::nullopt;
}

using namespace std::chrono;

namespace {

class Descriptor {
public:
    explicit Descriptor(int value) : value_(value) {}
    ~Descriptor() { close(); }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;

    int get() const { return value_; }
    void close() {
        if (value_ >= 0) {
            ::close(value_);
            value_ = -1;
        }
    }

private:
    int value_;
};

class InventoryChild {
public:
    explicit InventoryChild(pid_t pid) : pid_(pid) {}
    ~InventoryChild() {
        if (!status_) {
            ::kill(-pid_, SIGKILL);
            int status = 0;
            while (::waitpid(pid_, &status, 0) < 0 && errno == EINTR) {}
        }
    }
    InventoryChild(const InventoryChild&) = delete;
    InventoryChild& operator=(const InventoryChild&) = delete;

    std::optional<int> poll() {
        int status = 0;
        if (!status_ && ::waitpid(pid_, &status, WNOHANG) == pid_) {
            status_ = status;
        }
        return status_;
    }

private:
    pid_t pid_;
    std::optional<int> status_;
};
} // namespace

std::optional<std::string> command(std::vector<std::string> args) {
    int pipe[2];
    if (::pipe2(pipe, O_CLOEXEC) != 0) {
        return std::nullopt;
    }
    Descriptor input(pipe[0]);
    Descriptor output(pipe[1]);
    std::vector<char*> argv;
    for (auto& arg : args) {
        argv.push_back(arg.data());
    }
    argv.push_back(nullptr);

    posix_spawn_file_actions_t actions;
    if (::posix_spawn_file_actions_init(&actions) != 0) {
        return std::nullopt;
    }
    posix_spawnattr_t attributes;
    if (::posix_spawnattr_init(&attributes) != 0) {
        ::posix_spawn_file_actions_destroy(&actions);
        return std::nullopt;
    }
    pid_t pid = 0;
    const bool spawned =
        ::posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0 &&
        ::posix_spawn_file_actions_adddup2(&actions, output.get(), STDOUT_FILENO) == 0 &&
        ::posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0 &&
        ::posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETPGROUP) == 0 &&
        ::posix_spawnattr_setpgroup(&attributes, 0) == 0 &&
        ::posix_spawnp(&pid, argv.front(), &actions, &attributes, argv.data(), environ) == 0;
    ::posix_spawnattr_destroy(&attributes);
    ::posix_spawn_file_actions_destroy(&actions);
    if (!spawned) {
        return std::nullopt;
    }
    InventoryChild child(pid);
    output.close();
    const auto deadline = steady_clock::now() + seconds(5);
    std::string result;
    for (bool eof = false; steady_clock::now() < deadline;) {
        if (eof) {
            if (const auto status = child.poll()) {
                return WIFEXITED(*status) && WEXITSTATUS(*status) == 0 ? std::optional(trim(result)) : std::nullopt;
            }
        }
        pollfd ready{input.get(), POLLIN, 0};
        const auto polled = ::poll(eof ? nullptr : &ready, eof ? 0 : 1, 25);
        if (polled < 0 && errno != EINTR) {
            break;
        }
        if (polled > 0) {
            std::array<char, 4096> buffer{};
            const auto count = ::read(input.get(), buffer.data(), buffer.size());
            if (count < 0 && errno != EINTR) {
                break;
            }
            if (count == 0) {
                eof = true;
            }
            if (count > 0) {
                result.append(buffer.data(), static_cast<std::size_t>(count));
                if (result.size() > 1024 * 1024) {
                    break;
                }
            }
        }
    }
    return std::nullopt;
}

Json process_counts() {
    Json counts = Json::object();
    for (const auto name : hub_processes) {
        counts[name] = 0;
    }
    std::error_code error;
    for (fs::directory_iterator it("/proc", error), end; !error && it != end; it.increment(error)) {
        const auto pid = it->path().filename().string();
        if (!std::ranges::all_of(pid, [](char c) { return c >= '0' && c <= '9'; })) {
            continue;
        }
        if (const auto comm = read_text(it->path() / "comm")) {
            const auto name = trim(*comm);
            if (counts.contains(name)) {
                counts[name] = counts[name].get<unsigned>() + 1;
            }
        }
    }
    if (error) {
        for (auto& count : counts) {
            count = nullptr;
        }
    }
    return counts;
}

Json properties(const std::string& text) {
    Json rows = Json::object();
    std::istringstream lines(text);
    for (std::string line; std::getline(lines, line);) {
        if (const auto split = line.find('='); split != line.npos) {
            rows[line.substr(0, split)] = line.substr(split + 1);
        }
    }
    return rows;
}

Json systemd_unit(const char* name) {
    const auto rows = properties(command({"systemctl", "show", "--no-pager",
        "--property=LoadState,ActiveState,UnitFileState", name}).value_or(""));
    return {{"load", rows.value("LoadState", "unknown")}, {"active", rows.value("ActiveState", "unknown")},
            {"enabled", rows.value("UnitFileState", "unknown")}};
}

bool executable_available(const char* program) {
    const char* path = std::getenv("PATH");
    std::string_view search = path ? path : "/bin:/usr/bin";
    for (;;) {
        const auto delimiter = search.find(':');
        const auto directory = search.substr(0, delimiter);
        const auto candidate = fs::path(directory.empty() ? "." : directory) / program;
        struct stat info{};
        if (::stat(candidate.c_str(), &info) == 0 && S_ISREG(info.st_mode) && ::access(candidate.c_str(), X_OK) == 0) {
            return true;
        }
        if (delimiter == search.npos) {
            return false;
        }
        search.remove_prefix(delimiter + 1);
    }
}

std::string os_value(const Json& vars, const char* name) {
    auto value = vars.value(name, std::string("unknown"));
    const auto first = value.find_first_not_of('"');
    return first == value.npos ? "" : value.substr(first, value.find_last_not_of('"') - first + 1);
}

} // namespace dc24h::stage2::preflight_detail
