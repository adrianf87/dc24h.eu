#include "beta_test_support.hpp"
#include "process_test_command.hpp"
#include "public_stage2_preflight.hpp"

namespace {
using namespace beta_test;
using dc24h::stage2::assess;
using dc24h::stage2::path_metadata;

Json good_report() {
    Json report = {
        {"source", {{"matches_expected", true}}},
        {"host", {{"os_id", "debian"}, {"os_major", "13"}, {"systemd_pid1", true},
                  {"systemd_manager", true}, {"elevated_inventory", true}}},
        {"guards", {{"operator_marker_exists", false}, {"operator_marker_status_known", true},
                    {"template_contract_valid", true}}},
    };
    for (const auto name : dc24h::stage2::services) {
        report["services"][name] = {{"load", "not-found"}, {"active", "inactive"}};
    }
    for (const auto name : dc24h::stage2::hub_processes) {
        report["processes"][name] = 0;
    }
    for (const auto name : dc24h::stage2::stable_paths) {
        report["paths"][name] = {{"type", "missing"}};
    }
    for (const auto name : dc24h::stage2::required_tools) {
        report["tools"][name] = true;
    }
    return report;
}

void blocked(const Json& report, std::initializer_list<std::string_view> expected,
             std::source_location where = std::source_location::current()) {
    const auto classification = assess(report);
    const auto& findings = classification.at("findings");
    require(classification.at("preflight") == "BLOCKED", "Unsafe inventory was accepted", where);
    for (const auto code : expected) {
        bool found = false;
        for (const auto& finding : findings) {
            found |= finding == code;
        }
        require(found, "Missing inventory finding " + std::string(code), where);
    }
}

void classifications() {
    const auto healthy = good_report();
    const auto clear = assess(healthy);
    require(clear.at("preflight") == "INVENTORY_CLEAR" && clear.at("findings").empty(), "Valid inventory was blocked");
    for (const auto key : {"production_go", "private_state_migration_go", "public_listener_go"}) {
        require(clear.at(key) == false, "Read-only inventory authorized activation");
    }

    auto report = healthy;
    report["source"]["matches_expected"] = false;
    blocked(report, {"SOURCE_SHA_MISMATCH"});
    report = healthy;
    report["host"]["os_id"] = "ubuntu";
    report["host"]["os_major"] = "24";
    blocked(report, {"DEBIAN_13_REQUIRED"});
    report = healthy;
    report["host"]["systemd_manager"] = false;
    blocked(report, {"SYSTEMD_MANAGER_UNAVAILABLE"});
    report = healthy;
    report["host"]["elevated_inventory"] = false;
    report["guards"]["operator_marker_status_known"] = false;
    blocked(report, {"INVENTORY_REQUIRES_ROOT", "MARKER_STATUS_UNKNOWN"});
    report = healthy;
    report["services"]["dc24h-twilight.service"]["active"] = "activating";
    report["paths"]["/var/lib/dc24h"]["type"] = "unavailable";
    blocked(report, {"SERVICE_NOT_INACTIVE:dc24h-twilight.service", "PATH_METADATA_UNAVAILABLE:/var/lib/dc24h"});

    for (const auto name : dc24h::stage2::services) {
        report = healthy;
        report["services"][name]["active"] = "active";
        blocked(report, {"LIVE_HUB_SERVICE_PRESENT:" + std::string(name)});
    }
    report = healthy;
    report["services"]["dc24h.service"]["load"] = "loaded";
    blocked(report, {"TARGET_UNIT_NAME_IN_USE:dc24h.service"});
    report = healthy;
    report["services"]["dc24h.service"]["active"] = "unknown";
    report["processes"]["dc24h-twilight"] = 1;
    blocked(report, {"SERVICE_STATUS_UNKNOWN:dc24h.service", "HUB_PROCESS_PRESENT_OR_UNVERIFIED:dc24h-twilight"});

    report = healthy;
    report["guards"]["operator_marker_exists"] = true;
    blocked(report, {"EXISTING_MARKER_REQUIRES_OWNER_REVIEW"});
    report = healthy;
    report["guards"]["template_contract_valid"] = false;
    report["tools"]["dpkg"] = false;
    blocked(report, {"UNIT_OR_STATUS_CONTRACT_MISMATCH", "REQUIRED_TOOL_MISSING"});
}

void inventory_contract(const fs::path& source) {
    const TestDirectory directory("dc24h-stage2");
    const auto target = directory.path / "private";
    const auto link = directory.path / "link";
    write_private_file(target, "PRIVATE SECRET");
    fs::create_symlink(target, link);
    const auto metadata = path_metadata(link);
    require(metadata.at("type") == "symlink", "Inventory followed symlink");
    excludes(metadata.dump(), "PRIVATE SECRET");
    auto report = good_report();
    report["paths"]["/etc/dc24h"] = metadata;
    blocked(report, {"SYMLINK_REQUIRES_REVIEW:/etc/dc24h"});

    constexpr auto raw = R"([
        {"ifname":"lo","addr_info":[{"family":"inet","local":"127.0.0.1"}]},
        {"ifname":"ens3","addr_info":[{"family":"inet","local":"198.51.100.4"},
                                     {"family":"inet6","local":"2001:db8::1"}]}
    ])";
    const auto network = dc24h::stage2::network_summary(raw);
    require(network.at("nonloopback_ipv4") == 1 && network.at("nonloopback_ipv6") == 1, "Wrong address-family totals");
    excludes(network.dump(), "198.51.100.4");
    excludes(network.dump(), "2001:db8::1");
    require(network.at("public_ipv4_identity_verified") == false, "Inventory treated address counts as identity proof");
    require(dc24h::stage2::template_contract(source), "Shipped service or WebAdmin contract differs");
}
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        require(argc == 3, "Expected the source tree and preflight executable");
        classifications();
        inventory_contract(argv[1]);
        capture({argv[2], "--source-dir", argv[1], "--expected-sha", "invalid"}).expect(2);
    });
}
