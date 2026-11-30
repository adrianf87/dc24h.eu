#include "ci_release_policy.hpp"

#include <iostream>

namespace {
const std::map<std::string, std::vector<std::string>> reports{
    {"beta07-supply-chain.json", {"npm_lock_sha256", "sbom_components", "pinned_actions"}},
    {"beta07-npm-audit.json", {"production_dependencies_audited", "advisory_totals"}},
    {"beta07-transport-performance.json", {"profiles", "within_profile_windows_comparable"}},
    {"beta07-bounded-faults.json", {"required_cases", "all_required_fault_cases_passed"}},
    {"beta07-dpkg-rollback.json", {"actual_dpkg_installed_upgrade_downgrade", "fresh_sql_and_five_store_preflight_succeeded"}},
    {"stage1-matched-recovery.json", {"matched_restore_completed", "fresh_rollback_completed"}},
    {"beta06-integrated-chaos.json", {"ci_regression_gate_passed", "production_claim"}},
};

ci_tool::Json evaluate(const ci_tool::Json& manifest, const std::string& sha,
                       const ci_tool::fs::path& directory, const ci_tool::fs::path& root) {
    using namespace ci_evidence;
    const auto verified = ci_stage1::evaluate(manifest, sha);
    ci_release::metadata(root, {
        {"CMakeLists.txt", {"set(DC24H_VERSION \"beta-0.7.20\")"}},
        {"webadmin/src/lib/status.ts", {"WEBADMIN_VERSION = \"beta-0.7.20\""}},
        {"README.md", {"Current development version: beta-0.7.20"}},
        {"CHANGELOG.md", {"beta-0.7.20"}},
        {"doc/us/BETA_0.7_STAGE_V.md", {"NO-GO"}},
        {"doc/pl/BETA_0.7_STAGE_V.md", {"NO-GO"}}});
    ci_release::npm_identity(root, "0.7.20");
    const auto lock_sha = sha256(read(root / "webadmin/package-lock.json"));
    static const std::regex semver("[0-9]+\\.[0-9]+\\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?");
    static const std::regex pin("[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+){1,2}@[0-9a-f]{40}");
    for (const char* image : ci_stage1::images) {
        ci_tool::Json files = ci_tool::Json::object();
        for (const auto& [name, fields] : reports)
            files[name] = ci_release::report(directory / image, name, sha, image,
                name == "stage1-matched-recovery.json", fields);
        const auto& supply = files.at("beta07-supply-chain.json");
        const auto components = get(supply, "sbom_components"), pins = get(supply, "pinned_actions");
        ci_tool::require(get(supply, "npm_lock_sha256") == lock_sha &&
            components.is_array() && !components.empty() && pins.is_array() && !pins.empty() &&
            get(supply, "npm_transitive_locked_packages") == components.size() &&
            get(supply, "npm_registry_integrity_entries") == components.size(),
            "Invalid npm/action supply-chain provenance");
        for (const auto& row : components)
            ci_tool::require(exact_keys(row, {"package", "version", "integrity_sha256"}) &&
                !str(get(row, "package")).empty() &&
                match(get(row, "version"), semver) && hex64(get(row, "integrity_sha256")),
                "Malformed npm SBOM component");
        for (const auto& value : pins)
            ci_tool::require(match(value, pin), "Unpinned GitHub Action");
        const auto& audit = files.at("beta07-npm-audit.json");
        ci_tool::require(boolean(audit, "production_dependencies_audited", true) &&
            get(audit, "unreviewed_high_or_critical") == 0 &&
            boolean(audit, "raw_advisories_exported", false),
            "Production dependency advisory gate missing");
        const auto& metrics = files.at("beta07-transport-performance.json");
        const auto profiles = get(metrics, "profiles");
        ci_tool::require(boolean(metrics, "within_profile_windows_comparable", true) &&
            profiles.is_object() && profiles.size() == ci_perf::policy.size() &&
            boolean(metrics, "production_capacity_or_sla_claim", false),
            "Incomparable three-transport windows");
        for (const auto& [profile, policy] : ci_perf::policy) {
            const auto value = get(profiles, profile.c_str());
            ci_perf::validate_profile_summary(profile, value);
            ci_tool::require(numeric(get(value, "min_success_rps"), policy.min_rps, 10000),
                "Impossible throughput evidence");
        }
        const auto& faults = files.at("beta07-bounded-faults.json");
        const auto cases = get(faults, "case_seconds");
        ci_tool::require(boolean(faults, "all_required_fault_cases_passed", true) &&
            boolean(faults, "production_sla_claim", false) &&
            boolean(faults, "read_only_aggregate_evidence", true) &&
            get(faults, "required_cases") == ci_tool::Json(ci_fault::required) &&
            get(faults, "case_terminal_bound_seconds") == ci_fault::maximum_seconds &&
            ci_release::keys_match(cases, ci_fault::required),
            "Incomplete bounded exhaustion evidence");
        for (auto it = cases.begin(); it != cases.end(); ++it)
            ci_tool::require(numeric(it.value(), 0, ci_fault::maximum_seconds),
                             "Unbounded exhaustion measurement");
        const auto& dpkg = files.at("beta07-dpkg-rollback.json");
        ci_tool::require(boolean(dpkg, "actual_dpkg_installed_upgrade_downgrade", true) &&
            boolean(dpkg, "fresh_sql_and_five_store_preflight_succeeded", true) &&
            boolean(dpkg, "production_package_or_rollback_claim", false),
            "Incomplete disposable package rollback");
        const auto& recovery = files.at("stage1-matched-recovery.json");
        ci_tool::require(boolean(recovery, "matched_restore_completed", true) &&
            boolean(recovery, "fresh_rollback_completed", true) &&
            boolean(recovery, "production_sla_claim", false),
            "Incomplete matched recovery");
        const auto& chaos = files.at("beta06-integrated-chaos.json");
        ci_tool::require(boolean(chaos, "ci_regression_gate_passed", true) &&
            boolean(chaos, "production_claim", false),
            "Incomplete integrated chaos evidence");
    }
    return {{"schema", 1}, {"source_sha", sha}, {"images", ci_stage1::images},
        {"required_jobs_declared_completed", verified.at("successful_required_jobs")},
        {"mandatory_redacted_reports_checked", reports.size() * ci_stage1::images.size()},
        {"offline_evidence_structure_complete", true},
        {"github_run_authenticity_independently_verified", false},
        {"owner_acceptance_required", true}, {"merge_authorized", false},
        {"production_deployment_authorized", false}};
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--root", "--manifest", "--reports", "--output"});
        const auto& root = args.at("--root");
        ci_tool::write_exclusive(args.at("--output"), evaluate(
            ci_evidence::read_json(args.at("--manifest")), ci_evidence::git_head(root),
            args.at("--reports"), root));
        std::cout << "Offline exact-head evidence structure complete; GitHub authenticity and Owner NO-GO remain\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Offline final-head candidate refused: " << error.what() << '\n';
        return 1;
    }
}
