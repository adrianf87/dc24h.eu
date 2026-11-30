// C++20 replacements for 13 Stage II inventory and 7 CI-provenance unit cases.
// Stage II uses a fixture-only Python bridge; CI provenance is validated natively.
#include "../scripts/ci_provenance.hpp"
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
namespace fs = std::filesystem;
fs::path source_root;
constexpr std::string_view sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
constexpr std::string_view other_sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

void require(bool condition, std::string_view context) {
    if (!condition) throw std::runtime_error(std::string(context));
}
void has(std::string_view text, std::string_view term, std::string_view context) {
    require(text.find(term) != std::string_view::npos,
            std::string(context) + ": missing " + std::string(term));
}
void lacks(std::string_view text, std::string_view term, std::string_view context) {
    require(text.find(term) == std::string_view::npos,
            std::string(context) + ": leaked " + std::string(term));
}
void write(const fs::path& path, std::string_view content) {
    fs::create_directories(path.parent_path());
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    require(static_cast<bool>(stream), "Unable to create synthetic fixture");
    stream.write(content.data(), static_cast<std::streamsize>(content.size()));
    require(static_cast<bool>(stream), "Unable to write synthetic fixture");
}
std::string read(const fs::path& path) {
    std::ifstream stream(path, std::ios::binary);
    require(static_cast<bool>(stream), "Unable to read synthetic result");
    return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}
std::string json_quote(std::string_view text) {
    std::string result = "\"";
    for (const auto character : text) {
        if (character == '\\' || character == '"') result += '\\';
        if (character == '\n') { result += "\\n"; continue; }
        result += character;
    }
    return result + '"';
}

struct Scratch {
    fs::path path;
    Scratch() {
        auto pattern = (fs::temp_directory_path() / "dc24h-native-validate-XXXXXX").string();
        const auto created = ::mkdtemp(pattern.data());
        require(created != nullptr, "Unable to create private test directory");
        path = created;
    }
    Scratch(const Scratch&) = delete;
    Scratch& operator=(const Scratch&) = delete;
    ~Scratch() {
        std::error_code error;
        if (!path.empty()) fs::remove_all(path, error);
    }
};

// Minimal Python adapter: no test assertions, network, or subprocess calls.
// It only dispatches generated JSON fixtures to the production Python APIs.
constexpr std::string_view bridge = R"PY(
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(sys.argv[1]) / "scripts"))
sys.path.insert(0, str(Path(sys.argv[1]) / "tests"))
from native_evidence_bridge import evaluate as native_evaluate
root = Path(sys.argv[1])
policy = native_evaluate(root, "public2", {"action": "constants"})

request = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
mode = request["mode"]

def patch(target):
    for update in request.get("updates", []):
        node = target
        for key in update["path"][:-1]:
            node = node[key]
        key = update["path"][-1]
        if update.get("remove"):
            del node[key]
        else:
            node[key] = update["value"]

try:
    if mode == "stage2":
        report = {
            "source": {"matches_expected": True},
            "host": {"os_id": "debian", "os_major": "13", "systemd_pid1": True,
                     "systemd_manager": True, "elevated_inventory": True},
            "services": {name: {"load": "not-found", "active": "inactive"}
                         for name in policy["services"]},
            "processes": {name: 0 for name in policy["processes"]},
            "paths": {name: {"type": "missing"} for name in policy["paths"]},
            "tools": {name: True for name in policy["required_tools"]},
            "guards": {"operator_marker_exists": False,
                       "operator_marker_status_known": True,
                       "template_contract_valid": True},
        }
        patch(report)
        answer = native_evaluate(root, "public2", {"action": "assess", "report": report})
    elif mode == "path_metadata":
        answer = native_evaluate(root, "public2", {"action": "path", "path": request["path"]})
    elif mode == "network":
        answer = native_evaluate(root, "public2", {"action": "network",
                                                 "interfaces": request["interfaces"]})
    elif mode == "template":
        answer = native_evaluate(root, "public2", {"action": "template",
                                                 "root": str(root)})["valid"]
    else:
        raise ValueError("Unknown offline test operation")
    print(json.dumps({"ok": True, "result": answer}, sort_keys=True))
except Exception as failure:
    print(json.dumps({"ok": False, "type": type(failure).__name__,
                      "error": str(failure)}, sort_keys=True))
)PY";

std::string invoke(const Scratch& work, const std::string& request) {
    const auto input = work.path / "request.json";
    const auto output = work.path / "result.json";
    write(input, request);
    const auto pid = ::fork();
    require(pid >= 0, "Cannot start validator subprocess");
    if (pid == 0) {
        const int out = ::open(output.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (out < 0 || ::dup2(out, STDOUT_FILENO) < 0) _exit(127);
        ::close(out);
        ::execlp("python3", "python3", "-c", std::string(bridge).c_str(),
                 source_root.c_str(), input.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }
    int status = 0;
    pid_t waited;
    do { waited = ::waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
    require(waited == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
            "Offline validator adapter failed to run");
    return read(output);
}

std::string update(std::vector<std::string_view> path, std::string_view value) {
    std::string result = R"~({"path":[)~";
    for (const auto field : path) {
        if (!result.ends_with('[')) result += ',';
        result += json_quote(field);
    }
    return result + R"~(],"value":)~" + std::string(value) + '}';
}
std::string remove_field(std::vector<std::string_view> path) {
    auto result = update(std::move(path), "null");
    result.pop_back();
    return result + R"~(,"remove":true})~";
}
std::string request(std::string_view mode, const std::vector<std::string>& changes = {},
                    const std::vector<std::pair<std::string, std::string>>& args = {}) {
    std::string result = R"~({"mode":)~" + json_quote(mode) + R"~(,"updates":[)~";
    for (const auto& item : changes) {
        if (!result.ends_with('[')) result += ',';
        result += item;
    }
    result += R"~(],"args":{)~";
    for (const auto& [name, value] : args) {
        if (!result.ends_with('{')) result += ',';
        result += json_quote(name) + ':' + value;
    }
    return result + "}}";
}
void accepted(std::string_view response) { has(response, R"~("ok": true)~", "valid fixture"); }
void denied(std::string_view response) {
    has(response, R"~("ok": false)~", "invalid fixture");
    has(response, R"~("type": "ValueError")~", "fail-closed exception");
}
std::string ci(const std::vector<std::string>& changes = {},
               const std::vector<std::pair<std::string, std::string>>& args = {}) {
    using Json = ci_tool::Json;
    const auto input = Json::parse(request("ci", changes, args));
    Json report{{"schema", 1}, {"suite", "cpp-ubuntu-22.04-Debug"},
                {"commit_sha", std::string(sha)}, {"state", "passed"},
                {"tests", 120}, {"failures", 0}, {"skipped", 0}};
    for (const auto& change : input.at("updates")) {
        Json* node = &report;
        const auto& path = change.at("path");
        for (std::size_t i = 0; i + 1 < path.size(); ++i)
            node = &node->at(path.at(i).get<std::string>());
        const auto key = path.back().get<std::string>();
        if (change.value("remove", false)) node->erase(key);
        else (*node)[key] = change.at("value");
    }
    Json options{{"sha", std::string(sha)}, {"suite", "cpp-ubuntu-22.04-Debug"},
                 {"image", "ubuntu-22.04"}, {"environment", "github-hosted"},
                 {"release", "22.04"}};
    for (auto it = input.at("args").begin(); it != input.at("args").end(); ++it)
        options[it.key()] = it.value();
    try {
        const auto result = ci_provenance::validate(report,
            options.at("sha").get<std::string>(), options.at("suite").get<std::string>(),
            options.at("image").get<std::string>(), options.at("environment").get<std::string>(),
            options.at("release").get<std::string>());
        return Json{{"ok", true}, {"result", result}}.dump(1);
    } catch (const std::exception& error) {
        return Json{{"ok", false}, {"type", "ValueError"}, {"error", error.what()}}.dump(1);
    }
}
std::string stage2(const std::vector<std::string>& changes = {}) {
    Scratch work;
    return invoke(work, request("stage2", changes));
}

// Thirteen Stage II fail-closed and read-only checks, previously in Python unittest.
void test_read_only_inventory_never_authorizes_activation() {
    const auto result = stage2();
    accepted(result);
    has(result, R"~("preflight": "INVENTORY_CLEAR")~", "empty inventory");
    has(result, R"~("findings": [])~", "empty inventory");
    for (const auto flag : {"production_go", "private_state_migration_go", "public_listener_go"})
        has(result, json_quote(flag) + ": false", "no go decisions");
}
void test_wrong_source_or_distribution_fail_closed() {
    const auto wrong_source = stage2({update({"source", "matches_expected"}, "false")});
    accepted(wrong_source);
    has(wrong_source, "SOURCE_SHA_MISMATCH", "wrong source");
    const auto wrong_os = stage2({update({"host", "os_id"}, R"("ubuntu")"),
                                  update({"host", "os_major"}, R"("24")")});
    accepted(wrong_os);
    has(wrong_os, "DEBIAN_13_REQUIRED", "wrong distro");
}
void test_unavailable_systemd_manager_is_blocking() {
    const auto result = stage2({update({"host", "systemd_manager"}, "false")});
    accepted(result);
    has(result, "SYSTEMD_MANAGER_UNAVAILABLE", "systemd manager");
}
void test_nonroot_inventory_and_unreadable_marker_fail_closed() {
    const auto result = stage2({update({"host", "elevated_inventory"}, "false"),
                                update({"guards", "operator_marker_status_known"}, "false")});
    accepted(result);
    has(result, "INVENTORY_REQUIRES_ROOT", "root permission");
    has(result, "MARKER_STATUS_UNKNOWN", "unreadable marker");
}
void test_transitional_systemd_unit_and_unreadable_path_fail_closed() {
    const auto result = stage2({update({"services", "dc24h-twilight.service", "active"},
                                       R"("activating")"),
                                update({"paths", "/var/lib/dc24h", "type"},
                                       R"("unavailable")")});
    accepted(result);
    has(result, "SERVICE_NOT_INACTIVE:dc24h-twilight.service", "transition unit");
    has(result, "PATH_METADATA_UNAVAILABLE:/var/lib/dc24h", "unreadable path");
}
void test_live_old_or_new_service_blocks_inventory() {
    for (const auto service : {"dc24h.service", "dc24h-twilight.service"}) {
        const auto result = stage2({update({"services", service, "active"}, R"("active")")});
        accepted(result);
        has(result, std::string("LIVE_HUB_SERVICE_PRESENT:") + service, "live service");
        has(result, R"~("preflight": "BLOCKED")~", "live service state");
    }
}
void test_stopped_legacy_unit_at_target_name_blocks_install() {
    const auto result = stage2({update({"services", "dc24h.service", "load"}, R"("loaded")")});
    accepted(result);
    has(result, "TARGET_UNIT_NAME_IN_USE:dc24h.service", "loaded target");
    has(result, R"~("preflight": "BLOCKED")~", "loaded target state");
}
void test_unknown_service_or_existing_process_blocks_inventory() {
    const auto result = stage2({update({"services", "dc24h.service", "active"},
                                       R"("unknown")"),
                                update({"processes", "dc24h-twilight"}, "1")});
    accepted(result);
    has(result, "SERVICE_STATUS_UNKNOWN:dc24h.service", "unknown unit");
    has(result, "HUB_PROCESS_PRESENT_OR_UNVERIFIED:dc24h-twilight", "running hub");
}
void test_missing_marker_is_safe_but_existing_marker_requires_review() {
    const auto clean = stage2();
    accepted(clean);
    has(clean, R"~("preflight": "INVENTORY_CLEAR")~", "no marker");
    const auto result = stage2({update({"guards", "operator_marker_exists"}, "true")});
    accepted(result);
    has(result, "EXISTING_MARKER_REQUIRES_OWNER_REVIEW", "existing marker");
}
void test_wrong_unit_contract_and_missing_tools_fail_closed() {
    const auto result = stage2({update({"guards", "template_contract_valid"}, "false"),
                                update({"tools", "dpkg"}, "false")});
    accepted(result);
    has(result, "UNIT_OR_STATUS_CONTRACT_MISMATCH", "unit contract");
    has(result, "REQUIRED_TOOL_MISSING", "missing tool");
}
void test_symlink_is_reported_without_following_private_target() {
    Scratch work;
    const auto private_file = work.path / "private";
    const auto link = work.path / "link";
    write(private_file, "PRIVATE SECRET");
    fs::create_symlink(private_file, link);
    const auto metadata = invoke(work, R"~({"mode":"path_metadata","path":)~"
                                        + json_quote(link.string()) + '}');
    accepted(metadata);
    has(metadata, R"~("type": "symlink")~", "link metadata");
    lacks(metadata, "PRIVATE SECRET", "private target data");
    const auto result = stage2({update({"paths", "/etc/dc24h", "type"}, R"("symlink")")});
    accepted(result);
    has(result, "SYMLINK_REQUIRES_REVIEW:/etc/dc24h", "protected path symlink");
}
void test_network_inventory_redacts_raw_addresses() {
    Scratch work;
    const auto result = invoke(work, R"~({"mode":"network","interfaces":[
        {"ifname":"lo","addr_info":[{"family":"inet","local":"127.0.0.1"}]},
        {"ifname":"ens3","addr_info":[
          {"family":"inet","local":"198.51.100.4"},
          {"family":"inet6","local":"2001:db8::1"}]}]})~");
    accepted(result);
    has(result, R"~("nonloopback_ipv4": 1)~", "ipv4 count");
    has(result, R"~("nonloopback_ipv6": 1)~", "ipv6 count");
    has(result, R"~("public_ipv4_identity_verified": false)~", "identity redaction");
    lacks(result, "198.51.100.4", "redacted ipv4");
    lacks(result, "2001:db8::1", "redacted ipv6");
}
void test_shipped_service_and_webadmin_contract() {
    Scratch work;
    const auto result = invoke(work, R"({"mode":"template"})");
    accepted(result);
    has(result, R"~("result": true)~", "shipped service and webadmin contract");
}

// Seven provenance checks. All malformed reports must fail closed in the
// production validator rather than becoming accepted CI evidence.
void test_valid_exact_sha_and_supported_image() {
    for (const auto release : {"22.04", "24.04", "26.04"}) {
        const auto image = std::string("ubuntu-") + release;
        const auto result = ci({}, {{"image", json_quote(image)}, {"release", json_quote(release)}});
        accepted(result);
        has(result, std::string(R"~("source_sha": ")~") + std::string(sha) + '"',
            "matching commit sha");
        has(result, std::string(R"~("os_image": ")~") + image + '"', "runner image");
        has(result, R"~("production_attestation": false)~", "no prod attestation");
    }
}
void test_wrong_head_cannot_reuse_old_evidence() {
    const auto result = ci({}, {{"sha", json_quote(other_sha)}});
    denied(result);
    has(result, "Wrong-head", "wrong-head evidence");
}
void test_missing_zero_or_malformed_sha() {
    for (const auto& bad : {json_quote(""), json_quote(std::string(40, '0')),
                           json_quote(std::string(39, 'a')), json_quote(std::string(40, 'A')),
                           std::string("null")}) {
        denied(ci({}, {{"sha", bad}}));
    }
}
void test_skipped_failed_and_not_run_are_never_green() {
    for (const auto& change : {
             update({"state"}, R"("failed")"), update({"state"}, R"("not-run")"),
             update({"failures"}, "1"), update({"skipped"}, "1"),
             update({"tests"}, "0")}) {
        denied(ci({change}));
    }
}
void test_unreviewed_and_fabricated_shapes_rejected() {
    for (const auto& change : {
             update({"tests"}, "true"), update({"schema"}, "true"),
             update({"skipped"}, "false"), update({"tests"}, "-1")}) {
        denied(ci({change}));
    }
    denied(ci({update({"state"}, R"("passed ")"),
               update({"notes"}, R"("unknown")")}));
    denied(ci({remove_field({"failures"})}));
}
void test_unsupported_or_mismatched_runner_refused() {
    for (const auto& args : {
             std::vector<std::pair<std::string, std::string>>{{"image", json_quote("ubuntu-20.04")}},
             {{"image", json_quote("debian-13")}},
             {{"environment", json_quote("self-hosted")}},
             {{"release", json_quote("24.04")}}}) {
        denied(ci({}, args));
    }
}
void test_wrong_suite_and_invalid_suite() {
    denied(ci({}, {{"suite", json_quote("cpp-ubuntu-22.04-Release")}}));
    denied(ci({}, {{"suite", json_quote("../../leak")}}));
}

struct Test {
    std::string_view group;
    std::string_view name;
    void (*run)();
};
constexpr Test cases[] = {
    {"stage2", "read_only_inventory_never_authorizes_activation",
     test_read_only_inventory_never_authorizes_activation},
    {"stage2", "wrong_source_or_distribution_fail_closed",
     test_wrong_source_or_distribution_fail_closed},
    {"stage2", "unavailable_systemd_manager_is_blocking",
     test_unavailable_systemd_manager_is_blocking},
    {"stage2", "nonroot_inventory_and_unreadable_marker_fail_closed",
     test_nonroot_inventory_and_unreadable_marker_fail_closed},
    {"stage2", "transitional_systemd_unit_and_unreadable_path_fail_closed",
     test_transitional_systemd_unit_and_unreadable_path_fail_closed},
    {"stage2", "live_old_or_new_service_blocks_inventory",
     test_live_old_or_new_service_blocks_inventory},
    {"stage2", "stopped_legacy_unit_at_target_name_blocks_install",
     test_stopped_legacy_unit_at_target_name_blocks_install},
    {"stage2", "unknown_service_or_existing_process_blocks_inventory",
     test_unknown_service_or_existing_process_blocks_inventory},
    {"stage2", "missing_marker_is_safe_but_existing_marker_requires_review",
     test_missing_marker_is_safe_but_existing_marker_requires_review},
    {"stage2", "wrong_unit_contract_and_missing_tools_fail_closed",
     test_wrong_unit_contract_and_missing_tools_fail_closed},
    {"stage2", "symlink_is_reported_without_following_private_target",
     test_symlink_is_reported_without_following_private_target},
    {"stage2", "network_inventory_redacts_raw_addresses",
     test_network_inventory_redacts_raw_addresses},
    {"stage2", "shipped_service_and_webadmin_contract",
     test_shipped_service_and_webadmin_contract},
    {"ci", "valid_exact_sha_and_supported_image", test_valid_exact_sha_and_supported_image},
    {"ci", "wrong_head_cannot_reuse_old_evidence", test_wrong_head_cannot_reuse_old_evidence},
    {"ci", "missing_zero_or_malformed_sha", test_missing_zero_or_malformed_sha},
    {"ci", "skipped_failed_and_not_run_are_never_green",
     test_skipped_failed_and_not_run_are_never_green},
    {"ci", "unreviewed_and_fabricated_shapes_rejected",
     test_unreviewed_and_fabricated_shapes_rejected},
    {"ci", "unsupported_or_mismatched_runner_refused",
     test_unsupported_or_mismatched_runner_refused},
    {"ci", "wrong_suite_and_invalid_suite", test_wrong_suite_and_invalid_suite},
};
static_assert(std::size(cases) == 20);
}  // namespace

int main(int argc, char** argv) {
    if (argc != 2 && argc != 3) {
        std::cerr << "Usage: native_validation_policy_tests SOURCE_ROOT [stage2|ci]\n";
        return 2;
    }
    source_root = fs::absolute(argv[1]);
    const std::string_view selected = argc == 3 ? argv[2] : "";
    if (!selected.empty() && selected != "stage2" && selected != "ci") {
        std::cerr << "Unknown test group: " << selected << '\n';
        return 2;
    }
    unsigned executed = 0;
    unsigned failed = 0;
    for (const auto& test : cases) {
        if (!selected.empty() && test.group != selected) continue;
        ++executed;
        try {
            test.run();
            std::cout << "PASS " << test.group << '.' << test.name << '\n';
        } catch (const std::exception& error) {
            ++failed;
            std::cerr << "FAIL " << test.group << '.' << test.name << ": " << error.what() << '\n';
        }
    }
    std::cout << "Native validation policy: " << (executed - failed) << '/' << executed
              << " passed\n";
    return failed ? 1 : 0;
}
