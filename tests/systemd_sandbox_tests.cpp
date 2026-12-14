#include "process_test_command.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <map>
#include <regex>
#include <sstream>

#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using namespace process_test;
using Settings = std::map<std::string, std::string>;
using Unit = std::map<std::string, Settings>;

constexpr std::array sandbox_keys{
    "UMask", "NoNewPrivileges", "PrivateTmp", "PrivateDevices", "ProtectSystem", "ProtectHome",
    "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs", "ProtectControlGroups",
    "ProtectClock", "ProtectHostname", "ProtectProc", "ProcSubset", "RestrictAddressFamilies",
    "RestrictNamespaces", "RestrictRealtime", "RestrictSUIDSGID", "LockPersonality",
    "MemoryDenyWriteExecute", "SystemCallArchitectures", "CapabilityBoundingSet", "AmbientCapabilities",
    "SystemCallFilter", "SystemCallErrorNumber"};

const Settings required{
    {"Type", "simple"}, {"User", "dc24h"}, {"Group", "dc24h"}, {"UMask", "0077"},
    {"WorkingDirectory", "/var/lib/dc24h"}, {"ExecStart", "/usr/local/bin/dc24h --config /etc/dc24h/dc24h.ini"},
    {"StandardError", "journal"}, {"Restart", "on-failure"}, {"RestartSec", "3"}, {"TimeoutStopSec", "20"},
    {"KillMode", "mixed"}, {"KillSignal", "SIGTERM"}, {"NoNewPrivileges", "yes"}, {"PrivateTmp", "yes"},
    {"PrivateDevices", "yes"}, {"ProtectSystem", "strict"}, {"ProtectHome", "yes"}, {"ProtectKernelTunables", "yes"},
    {"ProtectKernelModules", "yes"}, {"ProtectKernelLogs", "yes"}, {"ProtectControlGroups", "yes"},
    {"ProtectClock", "yes"}, {"ProtectHostname", "yes"}, {"ProtectProc", "invisible"}, {"ProcSubset", "pid"},
    {"RestrictAddressFamilies", "AF_UNIX AF_INET AF_INET6"}, {"RestrictNamespaces", "yes"}, {"RestrictRealtime", "yes"},
    {"RestrictSUIDSGID", "yes"}, {"LockPersonality", "yes"}, {"MemoryDenyWriteExecute", "yes"},
    {"SystemCallArchitectures", "native"}, {"CapabilityBoundingSet", ""}, {"AmbientCapabilities", ""},
    {"SystemCallFilter", "@system-service"}, {"SystemCallErrorNumber", "EPERM"}, {"StateDirectory", "dc24h"},
    {"StateDirectoryMode", "0700"}, {"RuntimeDirectory", "dc24h"}, {"RuntimeDirectoryMode", "0700"},
    {"LogsDirectory", "dc24h"}, {"LogsDirectoryMode", "0750"}, {"ConfigurationDirectory", "dc24h"},
    {"ConfigurationDirectoryMode", "0755"}};

constexpr std::array forbidden{
    "User=root", "Group=root", "DynamicUser=", "Type=forking", "ExecStart=+", "sh -c", "bash ",
    "sudo ", "AF_PACKET", "AF_NETLINK", "AF_BLUETOOTH", "AmbientCapabilities=CAP", "CapabilityBoundingSet=CAP",
    "NoNewPrivileges=no", "PrivateTmp=no", "ProtectHome=no", "ProtectSystem=no", "ProtectSystem=false",
    "MemoryDenyWriteExecute=no"};

std::string trim(std::string_view text) {
    const auto first = text.find_first_not_of(" \t\r\n");
    return first == text.npos ? "" : std::string(text.substr(first, text.find_last_not_of(" \t\r\n") - first + 1));
}

bool env_is(const char* key, std::string_view expected) {
    const auto* value = std::getenv(key);
    return value && value == expected;
}

std::string replace(std::string text, std::string_view before, std::string_view after) {
    const auto offset = text.find(before);
    require(offset != text.npos, "Cannot find unit fixture directive " + std::string(before));
    return text.replace(offset, before.size(), after);
}

Unit parse_unit(std::string_view text) {
    Unit result;
    std::string section;
    std::istringstream input{std::string(text)};
    for (std::string raw; std::getline(input, raw);) {
        const auto line = trim(raw);
        if (line.empty() || line.starts_with('#') || line.starts_with(';')) {
            continue;
        }
        if (line.starts_with('[') && line.ends_with(']')) {
            section = line.substr(1, line.size() - 2);
            continue;
        }
        const auto equals = line.find('=');
        require(!section.empty() && equals != line.npos, "Invalid systemd unit line " + line);
        result[section][trim(line.substr(0, equals))] = trim(line.substr(equals + 1));
    }
    return result;
}

Arguments problems(const std::string& text) {
    Arguments errors;
    if (text.starts_with("\xef\xbb\xbf") || text.find("\xef\xbf\xbd") != text.npos) {
        errors.push_back("encoding");
    }
    auto parsed = parse_unit(text);
    const auto check = [](const Settings& section, const std::string& key, const std::string& expected) {
        const auto item = section.find(key);
        return item != section.end() && item->second == expected;
    };
    for (const auto& [key, expected] : required) {
        if (!check(parsed["Service"], key, expected)) {
            errors.push_back(key);
        }
    }
    const auto& unit = parsed["Unit"];
    if (!check(unit, "StartLimitIntervalSec", "60") || !check(unit, "StartLimitBurst", "5")) {
        errors.push_back("start limit");
    }
    if (!check(unit, "Conflicts", "dc24h-twilight.service") ||
        !check(unit, "After", "dc24h-twilight.service network-online.target") ||
        !check(unit, "AssertPathExists", "/etc/dc24h/dc24h-unit-migration-approved")) {
        errors.push_back("old/new systemd migration guard");
    }
    if (!check(parsed["Install"], "WantedBy", "multi-user.target")) {
        errors.push_back("install target");
    }
    for (const auto* phrase : forbidden) {
        if (text.find(phrase) != text.npos) {
            errors.emplace_back(phrase);
        }
    }
    return errors;
}

std::string checked_capture(const Arguments& args, std::chrono::milliseconds timeout = 15s) {
    const auto result = capture(args, timeout);
    require(result.status == 0, args.front() + " failed: " + result.out + result.err);
    return result.out;
}

bool live_systemd() {
    const auto result = capture({"/usr/bin/systemctl", "show", "-p", "Version", "--value"}, 15s);
    return result.status == 0 && !trim(result.out).empty();
}

std::optional<Arguments> host_prefix() {
    if (env_is("GITHUB_ACTIONS", "true") && env_is("RUNNER_ENVIRONMENT", "github-hosted") &&
        os_release_value("ID") == "ubuntu" && ::access("/usr/bin/sudo", X_OK) == 0) {
        const auto result = capture({"/usr/bin/sudo", "-n", "id", "-u"}, 10s);
        if (result.status == 0 && trim(result.out) == "0") {
            return Arguments{"/usr/bin/sudo", "-n", "--"};
        }
    }
    if (::geteuid() == 0 && !env_is("GITHUB_ACTIONS", "true")) {
        return Arguments{};
    }
    return std::nullopt;
}

void check_absent(const Arguments& prefix, const fs::path& path, const auto& invoke) {
    const auto result = invoke(append(prefix, {"/usr/bin/find", path.parent_path().string(), "-mindepth", "1",
        "-maxdepth", "1", "-name", path.filename().string(), "-print", "-quit"}));
    require(result.status == 0, "Could not verify fixture path " + path.string() + ": " + result.err);
    require(result.out.empty(), "Unexpected fixture path " + path.string());
}

void protected_path_regression() {
    const fs::path path = "/root/dc24h-write-test";
    const Arguments sudo{"/usr/bin/sudo", "-n", "--"};
    const Arguments expected{"/usr/bin/sudo", "-n", "--", "/usr/bin/find", "/root", "-mindepth", "1", "-maxdepth",
                             "1", "-name", "dc24h-write-test", "-print", "-quit"};
    const auto run = [&](CapturedCommand reply) {
        check_absent(sudo, path, [&](const Arguments& args) {
            require(args == expected, "Unexpected privileged path check");
            return reply;
        });
    };
    run({0, "", ""});
    for (const auto& [response, error] : std::array{
        std::pair{CapturedCommand{0, path.string() + '\n', ""}, "Unexpected fixture path"},
        std::pair{CapturedCommand{1, "", "Permission denied"}, "Permission denied"}}) {
        try {
            run(response);
            throw std::runtime_error("Expected a fixture path check failure");
        } catch (const std::runtime_error& failure) {
            contains(failure.what(), error);
        }
    }
}

void shipped_unit(const std::string& text) {
    const auto errors = problems(text);
    require(errors.empty(), errors.empty() ? "" : errors.front());
    require(!problems(replace(text, "User=dc24h", "User=root")).empty(), "Root unit was accepted");
    for (const auto* guard : {"Conflicts=dc24h-twilight.service",
                             "AssertPathExists=/etc/dc24h/dc24h-unit-migration-approved"}) {
        const auto weakened = problems(replace(text, guard, ""));
        require(std::find(weakened.begin(), weakened.end(), "old/new systemd migration guard") != weakened.end(),
                "A weakened migration guard was accepted");
    }
}

void offline_sysusers(const std::string& binary, const std::string& text, const fs::path& spec,
                      const Arguments& verifier_prefix) {
    const TestDirectory directory("dc24h-systemd");
    const auto unit = directory.path / "dc24h.service";
    const auto private_etc = directory.path / "root/etc";
    const auto fixture = replace(text, "ExecStart=/usr/local/bin/dc24h ", "ExecStart=" + binary + ' ');
    contains(fixture, "--config /etc/dc24h/dc24h.ini");
    write_private_file(unit, fixture);
    const auto verified = capture(append(verifier_prefix,
        {"/usr/bin/systemd-analyze", "--man=no", "--generators=no", "verify", unit.string()}), 15s);
    require(verified.status == 0, verified.err);
    excludes(verified.err, "Failed");

    fs::create_directories(private_etc);
    const auto before = read_file("/etc/passwd");
    require(before.find("\ndc24h:") == before.npos && !before.starts_with("dc24h:"), "Fixture host already has dc24h user");
    require(!fs::exists("/etc/systemd/system/dc24h.service") && !fs::exists("/etc/systemd/system/dc24h-twilight.service"),
            "Fixture host already has a dc24h unit");
    fs::copy_file("/etc/passwd", private_etc / "passwd");
    fs::copy_file("/etc/group", private_etc / "group");
    require(trim(read_file(spec)).ends_with("u dc24h - \"dc24h hub\" /var/lib/dc24h /usr/sbin/nologin"),
            "Unexpected shipped sysusers declaration");
    checked_capture({"/usr/bin/systemd-sysusers", "--root=" + private_etc.parent_path().string(), spec.string()});
    const auto after = read_file(private_etc / "passwd");
    require(std::regex_search(after, std::regex(R"((^|\n)dc24h:[^:\n]*:[1-9][0-9]*:[^:\n]*:[^:\n]*:/var/lib/dc24h:[^:\n]*nologin(\n|$))")),
            "Private sysusers account is missing or unsafe");
    require(read_file("/etc/passwd") == before, "System passwd changed during private sysusers provisioning");
}

struct Cleanup {
    std::function<void()> operation;
    ~Cleanup() {
        try {
            operation();
        } catch (const std::exception& error) {
            std::cerr << "Systemd cleanup failed: " << error.what() << '\n';
        }
    }
};

class HostedSandbox {
public:
    HostedSandbox(Arguments prefix, Unit definition)
        : prefix_(std::move(prefix)), service_(definition.at("Service")), units_(definition.at("Unit")) {
        const auto* account = ::getpwnam("nobody");
        require(account, "Missing nobody fixture user");
        const auto* group = ::getgrgid(account->pw_gid);
        require(group, "Missing nobody fixture group");
        group_ = group->gr_name;
        uid_ = std::to_string(account->pw_uid);
    }

    void migration() const {
        const auto name = unique_name("dc24h-migration-");
        const auto old = name + "-old.service";
        const auto next = name + "-new.service";
        const auto marker = "/run/" + name + ".approved";
        const auto system_dir = fs::path("/run/systemd/system");
        for (const auto& entry : {system_dir / old, system_dir / next, fs::path(marker)}) {
            absent(entry);
        }
        const TestDirectory definitions("dc24h-systemd-migration");
        const std::string plain = "[Service]\nType=exec\nExecStart=/usr/bin/sleep 60\nPrivateNetwork=yes\nNoNewPrivileges=yes\n";
        write_private_file(definitions.path / old, plain);
        write_private_file(definitions.path / next, "[Unit]\nConflicts=" +
            replace(units_.at("Conflicts"), "dc24h-twilight.service", old) + "\nAfter=" +
            replace(units_.at("After"), "dc24h-twilight.service", old) + "\nAssertPathExists=" + marker + '\n' + plain);
        const auto cleanup = [&] {
            (void)host({"/usr/bin/systemctl", "stop", next, old});
            (void)host({"/usr/bin/systemctl", "reset-failed", next, old});
            run({"/usr/bin/rm", "-f", "--", marker, (system_dir / old).string(), (system_dir / next).string()});
            run({"/usr/bin/systemctl", "daemon-reload"});
        };
        bool cleaned = false;
        const Cleanup guard{[&] { if (!cleaned) cleanup(); }};
        for (const auto& unit : {old, next}) {
            run({"/usr/bin/install", "-m", "0644", (definitions.path / unit).string(), (system_dir / unit).string()});
        }
        run({"/usr/bin/systemctl", "daemon-reload"});
        require(host({"/usr/bin/systemctl", "start", next}).status != 0 && show(next, "MainPID") == "0",
                "New unit started without migration approval");
        run({"/usr/bin/systemctl", "start", old});
        run({"/usr/bin/install", "-m", "0600", "/dev/null", marker});
        run({"/usr/bin/systemctl", "start", next});
        require(trim(checked_capture({"/usr/bin/systemctl", "is-active", next})) == "active" && show(old, "MainPID") == "0",
                "Renamed unit failed to replace the old unit");
        run({"/usr/bin/systemctl", "stop", next});
        run({"/usr/bin/rm", "--", marker});
        run({"/usr/bin/systemctl", "start", old});
        require(trim(checked_capture({"/usr/bin/systemctl", "is-active", old})) == "active" && show(next, "MainPID") == "0",
                "Rollback failed to restore the previous unit");
        cleanup();
        cleaned = true;
    }

    void hub(const std::string& binary) const {
        const auto name = unique_name("dc24h-sandbox-");
        const auto unit = name + ".service";
        const auto stage = "/var/lib/" + name;
        const auto runtime = "/run/" + name;
        absent(stage);
        absent(runtime);
        const auto cleanup = [&] {
            (void)host({"/usr/bin/systemctl", "stop", unit});
            run({"/usr/bin/rm", "-rf", "--", stage, runtime});
        };
        bool cleaned = false;
        const Cleanup guard{[&] { if (!cleaned) cleanup(); }};
        run({"/usr/bin/install", "-d", "-m", "0755", stage});
        run({"/usr/bin/install", "-m", "0755", binary, stage + "/dc24h"});
        const TestDirectory local("dc24h-sandbox-files");
        const auto token = random_token();
        const auto token_path = stage + "/admin.token";
        write_private_file(local.path / "admin.token", token + '\n');
        run({"/usr/bin/install", "-m", "0600", "-o", "nobody", "-g", group_, (local.path / "admin.token").string(), token_path});
        write_private_file(local.path / "hub.ini", "[network]\nlisten=127.0.0.1:0\n[api]\nenabled=on\nsocket=" +
                           runtime + "/admin.sock\ntoken_file=" + token_path + '\n');
        run({"/usr/bin/install", "-m", "0644", (local.path / "hub.ini").string(), stage + "/hub.ini"});

        auto command = append({"/usr/bin/systemd-run", "--unit=" + name, "--collect"}, properties(name));
        for (const auto* key : {"TimeoutStopSec", "KillMode", "KillSignal", "StandardError"}) {
            command.push_back(std::string("-p") + key + '=' + service_.at(key));
        }
        run(append(std::move(command), {stage + "/dc24h", "--config", stage + "/hub.ini"}));
        std::string log;
        std::smatch port;
        const std::regex listener(R"(Network listening on 127\.0\.0\.1:(\d+))");
        wait_for([&] {
            log = host({"/usr/bin/journalctl", "-u", unit, "--no-pager", "-o", "cat"}).out;
            return std::regex_search(log, port, listener) && log.find("Local API listening") != log.npos;
        }, 5s, "Sandboxed hub listeners did not become ready");
        excludes(log, token);
        (void)connect_ipv4_loopback(static_cast<unsigned>(std::stoul(port[1].str())), 2s);
        require(trim(run({"/usr/bin/stat", "--format=%a:%u", runtime})) == "700:" + uid_ &&
                trim(run({"/usr/bin/stat", "--format=%F:%a:%u", runtime + "/admin.sock"})) == "socket:600:" + uid_,
                "Runtime directory or socket permissions differ");
        const auto pid = show(unit, "MainPID");
        require(!pid.empty() && pid != "0", "Systemd did not report a hub PID");
        const fs::path proc = fs::path("/proc") / pid;
        const auto status = read_file(proc / "status");
        for (const auto* field : {"NoNewPrivs:\t1", "CapEff:\t0000000000000000", "CapBnd:\t0000000000000000"}) {
            contains(status, field);
        }
        require(trim(checked_capture({"/usr/bin/ps", "-o", "user=", "-p", pid})) == "nobody", "Unexpected hub process user");
        std::istringstream children(read_file(proc / "task" / pid / "children"));
        std::string writer, additional;
        require(static_cast<bool>(children >> writer) && !(children >> additional), "Expected a single log writer");
        run({"/usr/bin/kill", "-STOP", writer});
        const auto start = std::chrono::steady_clock::now();
        run({"/usr/bin/systemctl", "stop", unit}, 6s);
        require(std::chrono::steady_clock::now() - start < 5s && !fs::exists(fs::path("/proc") / writer),
                "Stalled log writer delayed shutdown or survived");
        const auto result = checked_capture({"/usr/bin/systemctl", "show", "-p", "ExecMainStatus", "-p", "Result", unit});
        contains(result, "ExecMainStatus=0");
        contains(result, "Result=success");
        cleanup();
        cleaned = true;
    }

    void writes() const {
        const auto name = unique_name("dc24h-write-");
        const auto state = "/var/lib/" + name;
        const auto runtime = "/run/" + name;
        const Arguments protected_paths{"/etc/" + name, "/usr/" + name, "/root/" + name};
        const auto paths = append({state, runtime}, protected_paths);
        for (const auto& entry : paths) {
            absent(entry);
        }
        const auto command = append({"/usr/bin/systemd-run", "--quiet", "--wait", "--collect", "--pipe"},
            append(properties(name, false), {"-pStateDirectory=" + name, "-pStateDirectoryMode=" + service_.at("StateDirectoryMode")}));
        const auto cleanup = [&] {
            run(append({"/usr/bin/rm", "-rf", "--"}, paths));
            for (const auto& entry : paths) {
                absent(entry);
            }
        };
        bool cleaned = false;
        const Cleanup guard{[&] { if (!cleaned) cleanup(); }};
        for (const auto& entry : protected_paths) {
            require(host(append(command, {"/usr/bin/touch", entry})).status != 0, "Protected write succeeded");
            absent(entry);
        }
        run(append(command, {"/usr/bin/touch", state + "/ok"}));
        require(trim(run({"/usr/bin/stat", "--format=%u:%a", state + "/ok"})) == uid_ + ":600" &&
                trim(run({"/usr/bin/stat", "--format=%a", state})) == "700", "Sandboxed writes used unsafe permissions");
        run(append(command, {"/usr/bin/touch", runtime + "/ok"}));
        cleanup();
        cleaned = true;
    }

private:
    static std::string unique_name(std::string_view prefix) {
        return std::string(prefix) + random_token().substr(0, 16);
    }

    CapturedCommand host(const Arguments& args, std::chrono::milliseconds timeout = 15s) const {
        return capture(append(prefix_, args), timeout);
    }

    std::string run(const Arguments& args, std::chrono::milliseconds timeout = 15s) const {
        return checked_capture(append(prefix_, args), timeout);
    }

    void absent(const fs::path& entry) const {
        check_absent(prefix_, entry, [](const auto& args) { return capture(args, 15s); });
    }

    static std::string show(const std::string& unit, const std::string& key) {
        return trim(checked_capture({"/usr/bin/systemctl", "show", "-p", key, "--value", unit}));
    }

    Arguments properties(const std::string& name, bool working_directory = true) const {
        Arguments result;
        for (const auto* key : sandbox_keys) {
            result.push_back(std::string("-p") + key + '=' + service_.at(key));
        }
        result = append(std::move(result), {"-pUser=nobody", "-pGroup=" + group_, "-pRuntimeDirectory=" + name,
                                           "-pRuntimeDirectoryMode=" + service_.at("RuntimeDirectoryMode")});
        if (working_directory) {
            result.push_back("-pWorkingDirectory=/var/lib/" + name);
        }
        return result;
    }

    Arguments prefix_;
    Settings service_;
    Settings units_;
    std::string group_;
    std::string uid_;
};

} // namespace

int main(int argc, char** argv) try {
    require(argc == 4 || (argc == 5 && std::string_view(argv[4]) == "--require-systemd-host"),
            "Expected hub executable, service file, sysusers file and optional --require-systemd-host");
    const bool must_run = argc == 5 || env_is("DC24H_REQUIRE_SYSTEMD_HOST", "1");
    const auto prefix = host_prefix();
    const bool manager = prefix && live_systemd();
    if (must_run) {
        require(manager && !(::geteuid() == 0 && env_is("GITHUB_ACTIONS", "true")),
                "Required systemd manager or unprivileged hosted runner with sudo is unavailable");
    }
    const auto text = read_file(argv[2]);
    shipped_unit(text);
    offline_sysusers(argv[1], text, argv[3], prefix.value_or(Arguments{}));
    protected_path_regression();
    if (manager) {
        const HostedSandbox sandbox(*prefix, parse_unit(text));
        if (must_run) {
            sandbox.migration();
        }
        if (!env_is("DC24H_SANITIZER", "address") && !env_is("DC24H_SANITIZER", "thread")) {
            sandbox.hub(argv[1]);
        }
        sandbox.writes();
    } else {
        std::cout << "Live systemd cases require an isolated systemd host with administrative access\n";
    }
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
