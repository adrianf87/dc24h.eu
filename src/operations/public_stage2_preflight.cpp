#include "public_stage2_preflight/internal.hpp"

namespace dc24h::stage2 {
using namespace preflight_detail;

namespace {
constexpr auto marker = "/etc/dc24h/dc24h-unit-migration-approved";
constexpr std::array optional_tools{"node", "npm", "ncdc", "openssl", "ip", "ss"};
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
    const auto status_contract = read_text(source / "webadmin/src/lib/status-contract.ts");
    const auto linux_targets = read_text(source / "cmake/LinuxTargets.cmake");
    const auto& identity_declarations = status_contract ? *status_contract : *webadmin;
    const auto& executable_declarations = linux_targets ? *linux_targets : *cmake;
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
           identity_declarations.find("server.product_id === PRODUCT_ID && server.name === PRODUCT_NAME") != std::string::npos &&
           executable_declarations.find("add_executable(dc24h src/main.cpp)") != std::string::npos &&
           executable_declarations.find("OUTPUT_NAME dc24h-twilight") == std::string::npos &&
           cmake->find("OUTPUT_NAME dc24h-twilight") == std::string::npos;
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
