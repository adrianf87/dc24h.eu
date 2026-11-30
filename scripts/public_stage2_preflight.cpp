// Bounded, read-only Debian 13 inventory; never authorizes activation.
#include "ci_evidence_policy.hpp"
#include <sys/stat.h>
#include <sys/utsname.h>
#include <iostream>
#include <optional>
#include <sstream>

namespace {
using ci_evidence::Json;
namespace fs = ci_tool::fs;
constexpr std::array services{"dc24h.service", "dc24h-twilight.service"};
constexpr std::array hub_processes{"dc24h", "dc24h-twilight"};
constexpr std::array stable_paths{"/etc/dc24h", "/var/lib/dc24h", "/run/dc24h",
    "/var/log/dc24h", "/opt/dc24h/webadmin", "/usr/local/share/dc24h/webadmin",
    "/usr/local/bin/dc24h", "/usr/local/bin/dc24h-twilight"};
constexpr std::array required_tools{"git", "cmake", "c++", "systemctl", "systemd-run",
    "dpkg", "dpkg-deb"};
constexpr std::array optional_tools{"node", "npm", "ncdc", "openssl", "ip", "ss"};
constexpr const char* marker = "/etc/dc24h/dc24h-unit-migration-approved";

std::optional<std::string> command(const std::vector<std::string>& args) {
    try {
        const auto outcome = ci_evidence::command(args, {}, 5, 64 * 1024);
        if (outcome.code == 0) return ci_evidence::trim(outcome.output);
    } catch (const std::exception&) { }
    return std::nullopt;
}
bool available(const std::string& executable) {
    const char* raw = std::getenv("PATH");
    if (!raw) return false;
    std::istringstream paths(raw);
    std::string dir;
    while (std::getline(paths, dir, ':')) {
        if (dir.empty()) dir = ".";
        if (::access((fs::path(dir) / executable).c_str(), X_OK) == 0) return true;
    }
    return false;
}
Json path_metadata(const std::string& path) {
    struct stat info{};
    if (::lstat(path.c_str(), &info) != 0)
        return {{"type", errno == ENOENT ? "missing" : "unavailable"}};
    const char* kind = S_ISLNK(info.st_mode) ? "symlink" :
        S_ISDIR(info.st_mode) ? "directory" : S_ISREG(info.st_mode) ? "file" : "other";
    std::ostringstream mode;
    mode << std::oct << std::setfill('0') << std::setw(4) << (info.st_mode & 07777);
    return {{"type", kind}, {"mode", mode.str()},
        {"uid", info.st_uid}, {"gid", info.st_gid}};
}
Json systemd_unit(const std::string& name) {
    const auto result = command({"systemctl", "show", "--no-pager",
        "--property=LoadState,ActiveState,UnitFileState", name});
    if (!result) return {{"load", "unknown"}, {"active", "unknown"}, {"enabled", "unknown"}};
    std::map<std::string, std::string> fields;
    std::istringstream lines(*result);
    std::string line;
    while (std::getline(lines, line)) {
        const auto split = line.find('=');
        if (split != std::string::npos) fields[line.substr(0, split)] = line.substr(split + 1);
    }
    const auto value = [&](const char* key) {
        const auto found = fields.find(key);
        return found == fields.end() ? std::string("unknown") : found->second;
    };
    return {{"load", value("LoadState")}, {"active", value("ActiveState")},
        {"enabled", value("UnitFileState")}};
}
Json process_counts() {
    Json counts = {{"dc24h", 0}, {"dc24h-twilight", 0}};
    std::error_code ec;
    fs::directory_iterator iterator("/proc", ec);
    if (ec) return {{"dc24h", nullptr}, {"dc24h-twilight", nullptr}};
    for (const auto& entry : iterator) {
        const auto pid = entry.path().filename().string();
        if (pid.empty() || !std::all_of(pid.begin(), pid.end(), [](unsigned char ch) {
            return std::isdigit(ch);
        })) continue;
        try {
            const auto name = ci_evidence::trim(ci_evidence::read(entry.path() / "comm", 1024));
            if (counts.contains(name)) ++counts[name].get_ref<Json::number_integer_t&>();
        } catch (const std::exception&) { }
    }
    return counts;
}
Json network_summary_from_interfaces(const Json& interfaces) {
    if (!interfaces.is_array()) return {{"available", false}};
    std::int64_t ipv4 = 0, ipv6 = 0;
    for (const auto& interface : interfaces) {
        if (!interface.is_object()) return {{"available", false}};
        if (ci_evidence::get(interface, "ifname") == "lo") continue;
        const auto addresses = ci_evidence::get(interface, "addr_info");
        if (addresses.is_null()) continue;
        if (!addresses.is_array()) return {{"available", false}};
        for (const auto& addr : addresses) {
            if (!addr.is_object()) return {{"available", false}};
            const auto kind = ci_evidence::get(addr, "family");
            if (kind == "inet") ++ipv4;
            if (kind == "inet6") ++ipv6;
        }
    }
    return {{"available", true}, {"interfaces", interfaces.size()},
        {"nonloopback_ipv4", ipv4}, {"nonloopback_ipv6", ipv6},
        {"public_ipv4_identity_verified", false}};
}
Json network_summary() {
    const auto output = command({"ip", "-j", "address", "show"});
    if (!output) return {{"available", false}};
    try { return network_summary_from_interfaces(Json::parse(*output)); }
    catch (const std::exception&) { return {{"available", false}}; }
}
bool template_contract(const fs::path& root) {
    try {
        const auto unit = ci_evidence::read(root / "config/dc24h.service.example");
        const auto webadmin = ci_evidence::read(root / "webadmin/src/lib/status.ts");
        const auto cmake = ci_evidence::read(root / "CMakeLists.txt", 8 * 1024 * 1024);
        std::set<std::string> lines;
        std::istringstream stream(unit);
        std::string line;
        while (std::getline(stream, line)) lines.insert(line);
        for (const char* required : {"Conflicts=dc24h-twilight.service",
            "After=dc24h-twilight.service network-online.target",
            "AssertPathExists=/etc/dc24h/dc24h-unit-migration-approved",
            "User=dc24h", "Group=dc24h", "StateDirectory=dc24h",
            "ExecStart=/usr/local/bin/dc24h --config /etc/dc24h/dc24h.ini"})
            if (!lines.contains(required)) return false;
        return webadmin.find("server.product_id === PRODUCT_ID && server.name === PRODUCT_NAME") !=
            std::string::npos && cmake.find("add_executable(dc24h src/main.cpp)") !=
            std::string::npos && cmake.find("OUTPUT_NAME dc24h-twilight") == std::string::npos;
    } catch (const std::exception&) { return false; }
}
Json assess(Json report) {
    using namespace ci_evidence;
    Json problems = Json::array();
    const auto block = [&](const std::string& code) { problems.push_back(code); };
    const auto& source = report.at("source");
    const auto& host = report.at("host");
    const auto& guards = report.at("guards");
    if (!boolean(source, "matches_expected", true)) block("SOURCE_SHA_MISMATCH");
    if (get(host, "os_id") != "debian" || get(host, "os_major") != "13")
        block("DEBIAN_13_REQUIRED");
    if (!boolean(host, "systemd_pid1", true) || !boolean(host, "systemd_manager", true))
        block("SYSTEMD_MANAGER_UNAVAILABLE");
    if (!boolean(host, "elevated_inventory", true)) block("INVENTORY_REQUIRES_ROOT");
    if (!boolean(guards, "template_contract_valid", true))
        block("UNIT_OR_STATUS_CONTRACT_MISMATCH");
    if (boolean(guards, "operator_marker_exists", true))
        block("EXISTING_MARKER_REQUIRES_OWNER_REVIEW");
    if (!boolean(guards, "operator_marker_status_known", true))
        block("MARKER_STATUS_UNKNOWN");
    for (auto it = report.at("services").begin(); it != report.at("services").end(); ++it) {
        if (it.key() == "dc24h.service" && get(it.value(), "load") != "not-found")
            block("TARGET_UNIT_NAME_IN_USE:" + it.key());
        const auto status = get(it.value(), "active");
        if (status == "active") block("LIVE_HUB_SERVICE_PRESENT:" + it.key());
        else if (status == "unknown") block("SERVICE_STATUS_UNKNOWN:" + it.key());
        else if (status != "inactive") block("SERVICE_NOT_INACTIVE:" + it.key());
    }
    for (auto it = report.at("processes").begin(); it != report.at("processes").end(); ++it)
        if (it.value().is_null() || !integer(it.value()) || it.value() > 0)
            block("HUB_PROCESS_PRESENT_OR_UNVERIFIED:" + it.key());
    for (auto it = report.at("paths").begin(); it != report.at("paths").end(); ++it) {
        const auto kind = get(it.value(), "type");
        if (kind == "symlink") block("SYMLINK_REQUIRES_REVIEW:" + it.key());
        else if (kind == "unavailable") block("PATH_METADATA_UNAVAILABLE:" + it.key());
    }
    const auto tools = report.at("tools");
    for (const char* name : required_tools)
        if (!boolean(tools, name, true)) { block("REQUIRED_TOOL_MISSING"); break; }
    report["findings"] = problems;
    report["preflight"] = problems.empty() ? "INVENTORY_CLEAR" : "BLOCKED";
    report["production_go"] = false;
    report["private_state_migration_go"] = false;
    report["public_listener_go"] = false;
    return report;
}

Json inventory(const fs::path& source, const std::string& expected) {
    using namespace ci_evidence;
    const auto sha = command({"git", "-C", source.string(), "rev-parse", "HEAD"});
    struct utsname system{};
    const bool uname_ok = ::uname(&system) == 0;
    std::string pid1;
    try { pid1 = trim(read("/proc/1/comm", 1024)); } catch (const std::exception&) { }
    const auto marker_info = path_metadata(marker);
    const auto os_id = os_release("ID"), os_version = os_release("VERSION_ID");
    const auto split = os_version.find('.');
    Json tools = Json::object(), unit_reports = Json::object(), paths = Json::object();
    for (const char* name : required_tools) tools[name] = available(name);
    for (const char* name : optional_tools) tools[name] = available(name);
    for (const char* name : services) unit_reports[name] = systemd_unit(name);
    for (const char* name : stable_paths) paths[name] = path_metadata(name);
    return assess({{"schema", 1}, {"stage", "public-stage-ii-debian13"},
        {"scope", "READ_ONLY_INVENTORY"},
        {"source", {{"expected_sha", expected}, {"actual_sha", sha ? Json(*sha) : Json()},
                    {"matches_expected", sha && *sha == expected}}},
        {"host", {{"os_id", os_id.empty() ? "unknown" : os_id},
            {"os_major", os_version.empty() ? "unknown" : os_version.substr(0, split)},
            {"kernel", uname_ok ? system.release : "unknown"},
            {"architecture", uname_ok ? system.machine : "unknown"},
            {"cpus", ::sysconf(_SC_NPROCESSORS_ONLN)}, {"systemd_pid1", pid1 == "systemd"},
            {"elevated_inventory", ::geteuid() == 0},
            {"systemd_manager", command({"systemctl", "show", "-p", "Version", "--value"}).has_value()}}},
        {"network", network_summary()}, {"tools", tools}, {"services", unit_reports},
        {"processes", process_counts()}, {"paths", paths},
        {"guards", {{"operator_marker_exists", get(marker_info, "type") != "missing"},
                    {"operator_marker_status_known", get(marker_info, "type") != "unavailable"},
                    {"template_contract_valid", template_contract(source)}}}});
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv, {"--source-dir", "--expected-sha"});
        ci_tool::require(ci_tool::valid_sha(args.at("--expected-sha")),
                         "Expected SHA must contain exactly forty lowercase hex characters");
        const auto report = inventory(fs::canonical(args.at("--source-dir")),
                                      args.at("--expected-sha"));
        std::cout << report.dump(2) << '\n';
        return report.at("preflight") == "BLOCKED" ? 2 : 0;
    } catch (const std::exception& error) {
        std::cerr << "Debian 13 read-only inventory refused: " << error.what() << '\n';
        return 2;
    }
}
