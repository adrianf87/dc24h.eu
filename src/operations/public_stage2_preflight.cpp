#include "public_stage2_preflight.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

namespace dc24h::stage2 {
namespace {
namespace fs = std::filesystem;
using namespace std::chrono;
constexpr auto marker = "/etc/dc24h/dc24h-unit-migration-approved";
constexpr std::array optional_tools{"node", "npm", "ncdc", "openssl", "ip", "ss"};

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
} // namespace

Json path_metadata(const fs::path& path) {
    struct stat item{};
    if (::lstat(path.c_str(), &item) != 0) {
        return {{"type", errno == ENOENT ? "missing" : "unavailable"}};
    }
    const char* kind = "other";
    if (S_ISLNK(item.st_mode)) {
        kind = "symlink";
    } else if (S_ISDIR(item.st_mode)) {
        kind = "directory";
    } else if (S_ISREG(item.st_mode)) {
        kind = "file";
    }
    std::ostringstream mode;
    mode << std::oct << std::setfill('0') << std::setw(4) << (item.st_mode & 07777U);
    return {{"type", kind}, {"mode", mode.str()}, {"uid", item.st_uid}, {"gid", item.st_gid}};
}

Json network_summary(std::optional<std::string_view> output) {
    if (output) {
        try {
            const auto interfaces = Json::parse(*output);
            if (interfaces.is_array()) {
                unsigned ipv4 = 0;
                unsigned ipv6 = 0;
                for (const auto& nic : interfaces) {
                    if (nic.value("ifname", "") == "lo") {
                        continue;
                    }
                    const auto addresses = nic.value("addr_info", Json::array());
                    if (!addresses.is_array()) {
                        return {{"available", false}};
                    }
                    for (const auto& address : addresses) {
                        const auto family = address.value("family", "");
                        ipv4 += family == "inet";
                        ipv6 += family == "inet6";
                    }
                }
                return {{"available", true}, {"interfaces", interfaces.size()}, {"nonloopback_ipv4", ipv4},
                        {"nonloopback_ipv6", ipv6}, {"public_ipv4_identity_verified", false}};
            }
        } catch (const Json::exception&) {
            // Malformed command output conveys no network evidence.
        }
    }
    return {{"available", false}};
}

bool template_contract(const fs::path& source) {
    const auto unit = read_text(source / "config/dc24h.service.example");
    const auto webadmin = read_text(source / "webadmin/src/lib/status.ts");
    const auto cmake = read_text(source / "CMakeLists.txt");
    if (!unit || !webadmin || !cmake) {
        return false;
    }
    const std::vector<std::string> required{
        "Conflicts=dc24h-twilight.service", "After=dc24h-twilight.service network-online.target",
        "AssertPathExists=" + std::string(marker), "User=dc24h", "Group=dc24h", "StateDirectory=dc24h",
        "ExecStart=/usr/local/bin/dc24h --config /etc/dc24h/dc24h.ini",
    };
    auto missing = required;
    std::istringstream lines(*unit);
    for (std::string line; std::getline(lines, line);) {
        if (line.ends_with('\r')) {
            line.pop_back();
        }
        std::erase(missing, line);
    }
    return missing.empty() &&
           webadmin->find("server.product_id === PRODUCT_ID && server.name === PRODUCT_NAME") != webadmin->npos &&
           cmake->find("add_executable(dc24h src/main.cpp)") != cmake->npos &&
           cmake->find("OUTPUT_NAME dc24h-twilight") == cmake->npos;
}

Json assess(Json report) {
    Json problems = Json::array();
    const auto& source = report.at("source");
    const auto& host = report.at("host");
    const auto& guards = report.at("guards");
    const auto block = [&](bool condition, std::string code) {
        if (condition) {
            problems.push_back(std::move(code));
        }
    };
    block(source.at("matches_expected") != true, "SOURCE_SHA_MISMATCH");
    block(host.at("os_id") != "debian" || host.at("os_major") != "13", "DEBIAN_13_REQUIRED");
    block(host.at("systemd_pid1") != true || host.at("systemd_manager") != true, "SYSTEMD_MANAGER_UNAVAILABLE");
    block(!host.value("elevated_inventory", false), "INVENTORY_REQUIRES_ROOT");
    block(guards.at("template_contract_valid") != true, "UNIT_OR_STATUS_CONTRACT_MISMATCH");
    block(guards.at("operator_marker_exists") == true, "EXISTING_MARKER_REQUIRES_OWNER_REVIEW");
    block(!guards.value("operator_marker_status_known", false), "MARKER_STATUS_UNKNOWN");
    for (const auto& [name, unit] : report.at("services").items()) {
        block(name == "dc24h.service" && unit.at("load") != "not-found", "TARGET_UNIT_NAME_IN_USE:" + name);
        const auto& active = unit.at("active");
        if (active == "active") {
            problems.push_back("LIVE_HUB_SERVICE_PRESENT:" + name);
        } else if (active == "unknown") {
            problems.push_back("SERVICE_STATUS_UNKNOWN:" + name);
        } else if (active != "inactive") {
            problems.push_back("SERVICE_NOT_INACTIVE:" + name);
        }
    }
    for (const auto& [name, count] : report.at("processes").items()) {
        block(count.is_null() || count.get<unsigned>() > 0, "HUB_PROCESS_PRESENT_OR_UNVERIFIED:" + name);
    }
    for (const auto& [name, metadata] : report.at("paths").items()) {
        block(metadata.at("type") == "symlink", "SYMLINK_REQUIRES_REVIEW:" + name);
        block(metadata.at("type") == "unavailable", "PATH_METADATA_UNAVAILABLE:" + name);
    }
    block(std::ranges::any_of(required_tools, [&](const char* tool) { return report.at("tools").at(tool) != true; }),
          "REQUIRED_TOOL_MISSING");

    report["preflight"] = problems.empty() ? "INVENTORY_CLEAR" : "BLOCKED";
    report["findings"] = std::move(problems);
    report["production_go"] = false;
    report["private_state_migration_go"] = false;
    report["public_listener_go"] = false;
    return report;
}

Json inventory(const fs::path& source, const std::string& expected) {
    const auto os_release = properties(read_text("/etc/os-release").value_or(""));
    const auto version = os_value(os_release, "VERSION_ID");
    const auto sha = command({"git", "-C", source.string(), "rev-parse", "HEAD"});
    const auto addresses = command({"ip", "-j", "address", "show"});
    const auto marker_meta = path_metadata(marker);
    struct utsname details{};
    ::uname(&details);
    const long cpus = ::sysconf(_SC_NPROCESSORS_ONLN);

    Json tools = Json::object();
    for (const auto tool : required_tools) {
        tools[tool] = executable_available(tool);
    }
    for (const auto tool : optional_tools) {
        tools[tool] = executable_available(tool);
    }
    Json units = Json::object();
    for (const auto service : services) {
        units[service] = systemd_unit(service);
    }
    Json paths = Json::object();
    for (const auto path : stable_paths) {
        paths[path] = path_metadata(path);
    }

    return assess({
        {"schema", 1}, {"stage", "public-stage-ii-debian13"}, {"scope", "READ_ONLY_INVENTORY"},
        {"source", {{"expected_sha", expected}, {"actual_sha", sha ? Json(*sha) : Json(nullptr)},
                    {"matches_expected", sha == expected}}},
        {"host", {{"os_id", os_value(os_release, "ID")}, {"os_major", version.substr(0, version.find('.'))},
                  {"kernel", details.release}, {"architecture", details.machine},
                  {"cpus", cpus > 0 ? Json(cpus) : Json(nullptr)},
                  {"systemd_pid1", trim(read_text("/proc/1/comm").value_or("")) == "systemd"},
                  {"elevated_inventory", ::geteuid() == 0},
                  {"systemd_manager", command({"systemctl", "show", "-p", "Version", "--value"}).has_value()}}},
        {"network", network_summary(addresses ? std::optional<std::string_view>(*addresses) : std::nullopt)},
        {"tools", std::move(tools)}, {"services", std::move(units)}, {"processes", process_counts()},
        {"paths", std::move(paths)},
        {"guards", {{"operator_marker_exists", marker_meta.at("type") != "missing"},
                    {"operator_marker_status_known", marker_meta.at("type") != "unavailable"},
                    {"template_contract_valid", template_contract(source)}}},
    });
}

} // namespace dc24h::stage2
