#include "ci_release_policy.hpp"

#include <iostream>

namespace {
constexpr std::array reports{"beta09-os-provenance.json", "beta09-security-envelope.json",
    "beta08-build-chain-audit.json", "beta08-transport-evidence.json",
    "beta09-stage3-gate.json", "beta09-systemd-node.json"};
constexpr std::array workflows{"build.yml", "stage4-ubuntu-vm-validation.yml",
    "beta07-codeql.yml", "beta08-hardening.yml", "beta09-stage4-storage.yml"};

bool github_verified(const ci_tool::Json& github, const std::string& sha) {
    using namespace ci_evidence;
    const auto mode = str(get(github, "mode")), branch = str(get(github, "branch"));
    const bool historical_branch = (mode == "pr" && branch == "beta-0.9.x-stage-full") ||
        (mode == "fix-pass" && branch == "beta-0.9.x-stage-full-fix-pass") ||
        (mode == "main" && branch == "main");
    const auto runs = get(github, "workflow_run_ids");
    ci_tool::require(get(github, "source_sha") == sha &&
        get(github, "repository") == "adrianf87/dc24h.eu-high-starter" &&
        historical_branch && boolean(github, "github_api_metadata_verified", true) &&
        boolean(github, "artifact_sha256_independently_verified", true) &&
        integer(get(github, "downloaded_artifact_count"), 12) &&
        boolean(github, "raw_credentials_exported", false) &&
        boolean(github, "production_deployment_authorized", false) &&
        ci_release::keys_match(runs, workflows) &&
        boolean(github, "owner_release_approval", false) &&
        boolean(github, "merge_authorized", false),
        "Unverified final-head GitHub ZIP-byte/PR evidence");
    std::set<std::int64_t> ids;
    for (auto it = runs.begin(); it != runs.end(); ++it) {
        ci_tool::require(it.value().is_object() && integer(get(it.value(), "id"), 1) &&
                         integer(get(it.value(), "attempt"), 1),
                         "Missing successful GitHub workflow run identifier");
        ids.insert(get(it.value(), "id").get<std::int64_t>());
    }
    ci_tool::require(ids.size() == workflows.size(), "Duplicate workflow run evidence");
    return true;
}

ci_tool::Json evaluate(const ci_tool::fs::path& root, const std::string& sha,
                       const ci_tool::fs::path& directory, const ci_tool::fs::path& hardening,
                       const ci_tool::Json& github) {
    using namespace ci_evidence;
    ci_tool::require(ci_tool::valid_sha(sha, true), "Invalid final source head");
    ci_release::metadata(root, {
        {"CMakeLists.txt", {"project(dc24h VERSION 0.9.20 LANGUAGES CXX)", "set(DC24H_VERSION \"beta-0.9.20\")"}},
        {"webadmin/src/lib/status.ts", {"WEBADMIN_VERSION = \"beta-0.9.20\""}},
        {"webadmin/tests/remote-incident-journal.test.ts", {"version: \"beta-0.9.20\""}},
        {"README.md", {"Current development version: beta-0.9.20"}},
        {"doc/README.md", {"Current development version: beta-0.9.20"}},
        {"webadmin/README.md", {"beta-0.9.20"}},
        {"CHANGELOG.md", {"beta-0.9.17–beta-0.9.20"}},
        {"doc/us/BETA_0.9_STAGE_V.md", {"NO-GO"}},
        {"doc/pl/BETA_0.9_STAGE_V.md", {"NO-GO"}}});
    ci_release::npm_identity(root, "0.9.20");
    const auto lock = ci_npm::locked_manifest(read(root / "webadmin/package.json"),
                                               read(root / "webadmin/package-lock.json"));
    for (const char* image : ci_release::images) {
        ci_tool::Json files = ci_tool::Json::object();
        for (const char* name : reports)
            files[name] = ci_release::report(directory / image, name, sha, image);
        const auto& os = files.at("beta09-os-provenance.json");
        const auto& transport = files.at("beta08-transport-evidence.json");
        const auto& envelope = files.at("beta09-security-envelope.json");
        const auto& stage3 = files.at("beta09-stage3-gate.json");
        const auto& systemd = files.at("beta09-systemd-node.json");
        for (const char* key : {"beta_0_9_9_old_installed_cpp_auth_browser_verified",
                                 "beta_0_9_10_private_dirfd_regressions_required_in_unit_job",
                                 "beta_0_9_11_hmac_six_component_recovery_verified",
                                 "beta_0_9_12_actual_systemd_cpp_and_node_ci_verified"})
            ci_tool::require(boolean(stage3, key, true), "Missing historical login or systemd evidence");
        ci_tool::require(boolean(stage3, "production_deployment_or_rollback_proven", false),
                         "Invalid production rollback claim");
        for (const char* key : {"compiled_node_production_only_dependencies",
                                 "actual_systemd_start_restart_stop", "unprivileged_systemd_service",
                                 "loopback_only_listener", "private_owner_only_five_file_state",
                                 "hardened_systemd_unit_properties"})
            ci_tool::require(boolean(systemd, key, true), "Missing installed systemd proof");
        ci_tool::require(boolean(systemd, "production_service_changed", false),
                         "Unexpected production service change");
        ci_tool::require(get(os, "npm_lock_sha256") == lock &&
            get(os, "runner_environment") == "github-hosted" &&
            boolean(os, "fully_reproducible_os_build", false) &&
            boolean(os, "apt_repository_snapshot_immutable", false) &&
            ci_release::keys_match(get(os, "selected_public_apt_versions"), ci_release::required_apt) &&
            hex64(get(os, "apt_full_installed_inventory_sha256")),
            "Missing hosted Ubuntu apt/build-chain inventory");
        ci_release::audit_evidence(files.at("beta08-build-chain-audit.json"), lock);
        ci_tool::require(get(transport, "npm_lock_sha256") == lock &&
            get(transport, "compiler_version") == get(os, "compiler_version") &&
            get(transport, "node_version") == get(os, "node_version") &&
            get(envelope, "npm_lock_sha256") == lock &&
            get(envelope, "apt_full_installed_inventory_sha256") ==
                get(os, "apt_full_installed_inventory_sha256") &&
            get(envelope, "profiles") == get(transport, "profiles") &&
            boolean(envelope, "within_profile_regression_envelope_passed", true) &&
            boolean(envelope, "all_required_faults_bounded", true) &&
            boolean(envelope, "across_protocol_capacity_equivalence", false) &&
            boolean(envelope, "production_sla_or_capacity_approved", false),
            "Unpinned or fabricated performance/drain evidence");
        const auto profiles = get(envelope, "profiles");
        for (const auto& [profile, unused] : ci_perf::policy) {
            (void)unused;
            ci_perf::validate_profile_summary(profile, get(profiles, profile.c_str()));
        }
    }
    const auto tsan = ci_release::report(hardening / "ubuntu-24.04", "tsan-provenance.json", sha, "ubuntu-24.04");
    const auto fuzz = ci_release::report(hardening / "ubuntu-24.04", "beta09-fuzz-envelope.json", sha, "ubuntu-24.04");
    ci_tool::require(get(tsan, "result") == "passed" && get(tsan, "suite") == "beta08-tsan" &&
        integer(get(tsan, "tests"), 8) &&
        boolean(fuzz, "both_required_fuzz_checks_passed", true) &&
        get(fuzz, "distinct_fuzzer_profiles") == Json::array({"adc_parser", "adc_fragments"}) &&
        get(fuzz, "required_runs") == 2048 && integer(get(fuzz, "observed_runs"), 2048) &&
        get(fuzz, "sanitizer_findings") == 0 &&
        boolean(fuzz, "raw_inputs_exported", false),
        "TSAN, distinct fuzz targets or sanitizer evidence missing");
    const bool independently_hashed = !github.is_null() && github_verified(github, sha);
    return {{"schema", 1}, {"source_sha", sha}, {"ubuntu_images", ci_release::images},
        {"locally_consistent_sanitized_reports", ci_release::images.size() * reports.size() + 2},
        {"offline_candidate_structure_qualified", true},
        {"independently_hashed_artifact_evidence_present", independently_hashed},
        {"final_github_authenticity_required", !independently_hashed},
        {"physical_devices_and_native_second_client_certified", false},
        {"production_rpo_rto_or_capacity_certified", false},
        {"owner_release_approval", false}, {"merge_authorized", false},
        {"production_deployment_authorized", false}, {"status", "NO-GO"}};
}
} // namespace

int main(int argc, char** argv) {
    try {
        // --github is optional. Parse only these two exact allowed arities.
        const bool has_github = argc == 11;
        const auto args = has_github ? ci_tool::arguments(argc, argv,
            {"--root", "--reports", "--hardening", "--github", "--output"}) :
            ci_tool::arguments(argc, argv, {"--root", "--reports", "--hardening", "--output"});
        const auto& root = args.at("--root");
        const auto github = has_github ? ci_evidence::read_json(args.at("--github")) : ci_tool::Json();
        ci_tool::write_exclusive(args.at("--output"), evaluate(root, ci_evidence::git_head(root),
            args.at("--reports"), args.at("--hardening"), github));
        std::cout << "Candidate offline evidence consistent; explicit Owner acceptance and CI still separate\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Beta-0.9.20 candidate/CI evidence incomplete; NO-GO.\n";
        return 1;
    }
}
