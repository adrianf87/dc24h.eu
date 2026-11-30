#include "ci_release_policy.hpp"

#include <iostream>

namespace {
constexpr std::array report_names{
    "beta07-supply-chain.json", "beta07-transport-performance.json",
    "beta08-transport-evidence.json", "beta08-build-chain-audit.json",
    "beta07-bounded-faults.json", "beta07-dpkg-rollback.json",
    "stage1-matched-recovery.json", "beta06-integrated-chaos.json"};

ci_tool::Json evaluate(const ci_tool::fs::path& root, const std::string& sha,
                       const ci_tool::fs::path& reports, const ci_tool::fs::path& hardening) {
    using namespace ci_evidence;
    ci_tool::require(ci_tool::valid_sha(sha), "Missing exact source head");
    ci_release::metadata(root, {
        {"CMakeLists.txt", {"project(dc24h VERSION 0.8.20", "set(DC24H_VERSION \"beta-0.8.20\")"}},
        {"webadmin/src/lib/status.ts", {"WEBADMIN_VERSION = \"beta-0.8.20\""}},
        {"webadmin/tests/remote-incident-journal.test.ts", {"version: \"beta-0.8.20\""}},
        {"README.md", {"Current development version: beta-0.8.20"}},
        {"doc/README.md", {"Current development version: beta-0.8.20"}},
        {"CHANGELOG.md", {"beta-0.8.17–beta-0.8.20"}},
        {"doc/us/BETA_0.8_STAGE_V.md", {"NO-GO"}},
        {"doc/pl/BETA_0.8_STAGE_V.md", {"NO-GO"}}});
    ci_release::npm_identity(root, "0.8.20");
    const auto lock_digest = sha256(read(root / "webadmin/package-lock.json"));
    for (const char* image : ci_release::images) {
        ci_tool::Json files = ci_tool::Json::object();
        for (const char* name : report_names)
            files[name] = ci_release::report(reports / image, name, sha, image,
                                            std::string_view(name) == "stage1-matched-recovery.json");
        const auto& supply = files.at("beta07-supply-chain.json");
        ci_tool::require(get(supply, "npm_lock_sha256") == lock_digest &&
            get(supply, "pinned_actions").is_array() &&
            !get(supply, "pinned_actions").empty(),
            "Dependency/action provenance does not match source");
        ci_release::audit_evidence(files.at("beta08-build-chain-audit.json"), lock_digest);
        const auto& transport = files.at("beta08-transport-evidence.json");
        ci_tool::require(boolean(transport, "all_three_profiles_recomputed", true) &&
            get(transport, "profiles") == get(files.at("beta07-transport-performance.json"), "profiles") &&
            get(transport, "npm_lock_sha256") == lock_digest &&
            boolean(transport, "cross_protocol_throughput_equivalent", false) &&
            boolean(transport, "production_sla_or_capacity_claim", false),
            "Missing reproducible transport evidence");
        const auto profiles = get(transport, "profiles");
        for (const auto& [profile, policy] : ci_perf::policy) {
            const auto row = get(profiles, profile.c_str());
            ci_tool::require(get(row, "windows") == 3 && get(row, "samples") == 3 * policy.requests &&
                get(row, "failed_requests") == 0 &&
                boolean(row, "ci_regression_envelope_passed", true) &&
                numeric(get(row, "max_observed_p99_ms"), 0, policy.p99_ceiling_ms),
                "Incomplete bounded transport samples");
        }
        const auto& fault = files.at("beta07-bounded-faults.json");
        ci_tool::require(boolean(fault, "all_required_fault_cases_passed", true) &&
            boolean(fault, "production_sla_claim", false), "Missing bounded fault/drain evidence");
        ci_tool::require(boolean(files.at("beta07-dpkg-rollback.json"),
            "actual_dpkg_installed_upgrade_downgrade", true) &&
            boolean(files.at("stage1-matched-recovery.json"), "matched_restore_completed", true) &&
            boolean(files.at("beta06-integrated-chaos.json"), "ci_regression_gate_passed", true),
            "Incomplete recovery/package/chaos checks");
    }
    const auto tsan = ci_release::report(hardening / "ubuntu-24.04", "tsan-provenance.json", sha, "ubuntu-24.04");
    const auto fuzz = ci_release::report(hardening / "ubuntu-24.04", "fuzz-smoke.json", sha, "ubuntu-24.04");
    ci_tool::require(get(tsan, "result") == "passed" && get(tsan, "suite") == "beta08-tsan" &&
        integer(get(tsan, "tests"), 3) &&
        boolean(fuzz, "all_required_fuzz_checks_passed", true) &&
        numeric(get(fuzz, "observed_runs"), 1024) &&
        get(fuzz, "sanitizer_findings") == 0 &&
        boolean(fuzz, "raw_traces_uploaded", false),
        "TSAN/fuzz missing, unsupported or incomplete");
    return {{"schema", 1}, {"source_sha", sha}, {"ubuntu_images", ci_release::images},
        {"locally_consistent_redacted_reports", ci_release::images.size() * report_names.size() + 2},
        {"offline_structure_qualified", true},
        {"authenticated_github_api_verification_still_required", true},
        {"owner_release_approval", false}, {"merge_authorized", false},
        {"production_deployment_authorized", false}};
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--root", "--reports", "--hardening", "--output"});
        const auto& root = args.at("--root");
        ci_tool::write_exclusive(args.at("--output"), evaluate(root, ci_evidence::git_head(root),
            args.at("--reports"), args.at("--hardening")));
        std::cout << "Offline evidence shape consistent; GitHub API authenticity and Owner approval still NO-GO\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Offline candidate evidence refused: " << error.what() << '\n';
        return 1;
    }
}
