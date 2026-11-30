// Offline bounded, disposable authenticated/ADC/ADCS/restore/rollback evidence.
// Never copies raw JUnit output or private fixture data into the report.
#include "ci_tool_common.hpp"

#include <array>
#include <iostream>
#include <set>

namespace {
using ci_tool::Json;
constexpr std::array files{
    "beta06-authenticated-https.json", "beta06-restored-login.json",
    "beta06-previous-version-rollback.json", "stage4-endurance.json",
    "loopback-probes.json", "beta06-authenticated-gate.json"};
constexpr std::array fault_cases{
    "transfers.protocol.process", "adc.login.process", "adc.close.process",
    "adcs.tls_security.process", "beta.04.stage4.recovery", "systemd.sandbox"};

bool flag(const Json& object, const char* name, bool expected) {
    return object.is_object() && object.contains(name) &&
        object.at(name).is_boolean() && object.at(name) == expected;
}
bool integer(const Json& object, const char* name, int expected) {
    return object.is_object() && object.contains(name) &&
        object.at(name).is_number_integer() && object.at(name) == expected;
}
double numeric(const Json& object, const char* name, double minimum = 0) {
    return ci_tool::number(ci_tool::required(object, name),
                            "Missing or invalid numeric CI evidence", minimum);
}

Json read_evidence(const ci_tool::fs::path& directory, const char* name) {
    const auto result = ci_tool::read_json(directory / name, 65536);
    ci_tool::require(result.is_object() && integer(result, "schema", 1),
                     "Malformed CI aggregate schema");
    return result;
}

Json evaluate(const ci_tool::fs::path& dir, const ci_tool::XmlDocument& junit,
              const std::string& sha, const std::string& image) {
    ci_tool::require(ci_tool::valid_sha(sha) && ci_tool::ubuntu_image(image),
                     "Invalid source SHA or Ubuntu image");
    std::array<Json, files.size()> rows;
    for (std::size_t i = 0; i < files.size(); ++i) rows[i] = read_evidence(dir, files[i]);
    const auto& [auth, restore, rollback, endurance, probe, gate] = rows;
    for (std::size_t i = 0; i < 3; ++i)
        ci_tool::require(rows[i].value("source_sha", Json()) == sha &&
                         rows[i].value("os_image", Json()) == image,
                         "Stale or wrong-head aggregate evidence");
    ci_tool::require(endurance.value("source_sha", Json()) == sha &&
        endurance.value("os", Json()) == image &&
        flag(endurance, "ci_regression_gate_passed", true) &&
        flag(endurance, "production_capacity_claim", false),
        "Unbound endurance regression evidence");
    ci_tool::require(integer(auth, "requests", 24) && integer(auth, "success", 24) &&
        integer(auth, "failure", 0) && integer(auth, "request_spacing_ms", 1100) &&
        integer(auth, "batch_spacing_ms", 2200) &&
        auth.value("evidence", Json()) == "real-account-admin-node-apache-authenticated-totp" &&
        flag(auth, "maintenance_mode", true) &&
        flag(auth, "hub_readonly_boundary_verified", true) &&
        flag(auth, "capacity_claim", false) && flag(auth, "synthetic_credentials_only", true) &&
        numeric(auth, "p99_ms") <= numeric(auth, "max_ci_p99_ms") &&
        numeric(auth, "successful_requests_per_second") > 0 &&
        numeric(auth, "cpu_mean_percent_one_core") <= 400,
        "Unqualified authenticated CI numeric evidence");
    const auto& rss = ci_tool::required(auth, "rss_after_kib");
    for (const char* name : {"account_admin", "gateway", "apache"}) {
        const auto& value = ci_tool::required(rss, name);
        ci_tool::require(value.is_number_integer() && value.get<long long>() > 0 &&
                         value.get<long long>() <= 524288,
                         "Missing or implausible process RSS");
    }
    for (const char* name : {
        "fresh_password_totp_login_accepted", "old_browser_cookie_refused",
        "revoked_passkey_login_options_refused", "real_browser_webauthn_exercised",
        "restored_browser_password_passkey_accepted", "restored_browser_summary_accepted",
        "restored_browser_assertion_replay_refused",
        "restored_browser_revoke_invalidated_session", "revoked_passkey_persisted_after_restart"})
        ci_tool::require(flag(restore, name, true), "Missing post-restore private auth proof");
    ci_tool::require(flag(restore, "production_recovery_claim", false),
                     "Unreviewed recovery claim");
    for (const char* name : {"historical_binary_distinct",
            "previous_binary_database_status_accepted",
            "fresh_mariadb_v11_and_five_private_files_restored"})
        ci_tool::require(flag(rollback, name, true), "Missing historical rollback proof");
    ci_tool::require(flag(rollback, "production_rollback_claim", false) &&
        ci_tool::required(rollback, "previous_version").is_string() &&
        ci_tool::required(rollback, "current_version").is_string() &&
        rollback.at("previous_version") != rollback.at("current_version"),
        "Rollback must be distinct and explicitly non-production");
    const auto& profiles = ci_tool::required(probe, "profiles");
    ci_tool::require(probe.value("evidence", Json()) == "isolated-ubuntu-vm-only" &&
                     profiles.is_object() && profiles.size() == 2 &&
                     profiles.contains("adc") && profiles.contains("adcs"),
                     "Missing ADC/ADCS real-process sample");
    for (const char* name : {"adc", "adcs"}) {
        const auto& item = profiles.at(name);
        ci_tool::require(item.is_object() && item.value("profile", Json()) == name &&
            integer(item, "requests", 12) && integer(item, "success", 12) &&
            integer(item, "failure", 0) && flag(item, "capacity_claim", false),
            "Invalid equivalent ADC/ADCS smoke workload");
    }
    ci_tool::require(gate.value("source_sha", Json()) == sha &&
        gate.value("os_image", Json()) == image &&
        flag(gate, "ci_regression_gate_passed", true),
        "Authenticated baseline gate failed");

    std::set<std::string> observed;
    for (const auto index : junit.cases()) {
        const auto& item = junit.nodes[index];
        const auto it = item.attrs.find("name");
        ci_tool::require(it != item.attrs.end() && observed.insert(it->second).second,
                         "Duplicate or unnamed fault test result");
        if (std::find(fault_cases.begin(), fault_cases.end(), it->second) != fault_cases.end())
            ci_tool::require(!junit.child_tag(index, "failure") &&
                             !junit.child_tag(index, "error") &&
                             !junit.child_tag(index, "skipped"),
                             "Failed or skipped required fault test");
    }
    for (const auto* name : fault_cases)
        ci_tool::require(observed.contains(name), "Missing fault injection tests");
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
        {"evidence", "bounded-disposable-chaos-with-independent-aggregate-gates"},
        {"required_fault_cases", fault_cases}, {"evidence_files", files},
        {"authenticated_requests", 24}, {"adc_adcs_smoke_each", 12},
        {"ci_regression_gate_passed", true}, {"production_claim", false},
        {"limitations", {"Separate synthetic fault windows; no atomic cross-process chaos transaction",
                         "No production capacity/RPO/RTO; browser ceremony is disposable only",
                         "No DC++/AirDC++ interoperability guarantee"}}};
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--evidence-dir", "--junit", "--sha", "--os-image", "--output"});
        const auto result = evaluate(args.at("--evidence-dir"),
            ci_tool::XmlDocument(ci_tool::read_file(args.at("--junit"), 1048576)),
            args.at("--sha"), args.at("--os-image"));
        ci_tool::write_exclusive(args.at("--output"), result);
        std::cout << "Authenticated/ADC/ADCS/restore/rollback/chaos CI aggregate PASS (synthetic only)\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Integrated chaos evidence refused; private details suppressed\n";
        return 2;
    }
}
