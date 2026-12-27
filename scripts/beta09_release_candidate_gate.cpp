#include "beta09_stage_evidence.hpp"

#include "beta08_stage_evidence.hpp"
#include "beta_qualification.hpp"

#include <limits>

namespace beta_test {
namespace {

constexpr std::array workflows{"build.yml", "stage4-ubuntu-vm-validation.yml", "beta07-codeql.yml",
                               "beta08-hardening.yml", "beta09-stage4-storage.yml"};

std::string historical_lock(const fs::path& root) {
    constexpr std::array required{
        std::pair{"CMakeLists.txt", "project(dc24h VERSION 0.9.20 LANGUAGES CXX)"},
        std::pair{"CMakeLists.txt", "set(DC24H_VERSION \"beta-0.9.20\")"},
        std::pair{"webadmin/src/lib/status.ts", "WEBADMIN_VERSION = \"beta-0.9.20\""},
        std::pair{"webadmin/tests/remote-incident-journal.test.ts", "version: \"beta-0.9.20\""},
        std::pair{"README.md", "Current development version: beta-0.9.20"},
        std::pair{"doc/README.md", "Current development version: beta-0.9.20"},
        std::pair{"webadmin/README.md", "beta-0.9.20"},
        std::pair{"CHANGELOG.md", "beta-0.9.17–beta-0.9.20"},
        std::pair{"doc/us/BETA_0.9_STAGE_V.md", "NO-GO"},
        std::pair{"doc/pl/BETA_0.9_STAGE_V.md", "NO-GO"}
    };
    for (const auto& [path, expected] : required) {
        require(read_file(root / path).find(expected) != std::string::npos,
                "Incomplete beta-0.9.20 candidate metadata or risk register");
    }
    const auto manifest_bytes = read_file(root / "webadmin/package.json");
    const auto lock_bytes = read_file(root / "webadmin/package-lock.json");
    const auto manifest = Json::parse(manifest_bytes);
    const auto lock = Json::parse(lock_bytes);
    const auto& base = member(member(lock, "packages"), "");
    require(member(manifest, "version") == "0.9.20" && member(lock, "version") == "0.9.20" &&
            member(base, "version") == "0.9.20" && member(lock, "name") == member(manifest, "name") &&
            member(base, "name") == member(manifest, "name"), "C++/Node/npm candidate identity is not aligned");
    return locked_npm_manifest(manifest_bytes, lock_bytes);
}

const Json* archived_reports(const Json* github, std::string_view workflow, std::string archive_prefix) {
    if (!github) {
        return nullptr;
    }
    const auto& run = member(github->at("workflow_run_ids"), workflow);
    archive_prefix += '-' + std::to_string(run.at("id").get<std::uint64_t>()) +
                      '-' + std::to_string(run.at("attempt").get<std::uint64_t>());
    const auto& hashes = member(github->at("report_sha256"), archive_prefix);
    require(hashes.is_object(), "Missing report digests for exact GitHub artifact attempt");
    return &hashes;
}

Json candidate_report(const fs::path& base, std::string_view image, const char* name, std::string_view sha,
                      const Json* hashes) {
    std::optional<std::string_view> expected_hash;
    if (hashes) {
        const auto& hash = member(*hashes, name);
        require(hash.is_string() && hex_string(hash.get_ref<const std::string&>(), 64),
                "Missing report digest from independently verified GitHub ZIP");
        expected_hash = hash.get_ref<const std::string&>();
    }
    auto report = read_beta09_report(base / image / name, expected_hash);
    require(beta09_report_matches(report, sha, image), "Wrong-head or wrong-host candidate report");
    return report;
}

void validate_profile(const Json& profile, const TransportPolicy& policy) {
    for (const auto& [name, expected] : {std::pair{"windows", transport_windows},
             std::pair{"samples", transport_windows * policy.requests}, std::pair{"failed_requests", 0}}) {
        const auto& value = member(profile, name);
        require(value.is_number_integer() && value == expected, "Missing successful performance samples");
    }
    require(member(profile, "ci_regression_envelope_passed") == true &&
            bounded_number(member(profile, "max_observed_p99_ms"), 0, policy.max_p99) &&
            bounded_number(member(profile, "max_cpu_percent_one_core"), 0, policy.max_cpu) &&
            bounded_number(member(profile, "rss_growth_kib"), 0, policy.max_rss_growth) &&
            bounded_number(member(profile, "min_success_rps"), policy.min_rps, std::numeric_limits<double>::max()),
            "Nonfinite or exceeded performance/resource budget");
}

void require_github(const Json& github, std::string_view sha) {
    const auto& mode = member(github, "mode");
    const auto& branch = member(github, "branch");
    const auto& runs = member(github, "workflow_run_ids");
    const auto& count = member(github, "downloaded_artifact_count");
    const auto& hashes = member(github, "report_sha256");
    // Per image: Debug, Release, two dependency audits and a VM archive.
    // The address, undefined, TSAN and fuzz archives are shared across the matrix.
    constexpr auto expected_artifacts = ubuntu_images.size() * 5 + 4;
    constexpr auto diagnostic = "Unverified final-head GitHub ZIP-byte/PR evidence";
    require(member(github, "source_sha") == sha && member(github, "repository") == "adrianf87/dc24h.eu-high-starter" &&
            ((mode == "pr" && branch == "beta-0.9.x-stage-full") ||
             (mode == "fix-pass" && branch == "beta-0.9.x-stage-full-fix-pass") || (mode == "main" && branch == "main")) &&
            member(github, "github_api_metadata_verified") == true &&
            member(github, "artifact_sha256_independently_verified") == true &&
            count.is_number_integer() && count == expected_artifacts && hashes.is_object() &&
            hashes.size() == expected_artifacts && member(github, "raw_credentials_exported") == false &&
            member(github, "production_deployment_authorized") == false && member(github, "owner_release_approval") == false &&
            member(github, "merge_authorized") == false && runs.is_object() && runs.size() == workflows.size(), diagnostic);
    std::set<std::uint64_t> ids;
    for (const auto* name : workflows) {
        const auto& run = member(runs, name);
        const auto& id = member(run, "id");
        const auto& attempt = member(run, "attempt");
        require(id.is_number_integer() && id > 0 && attempt.is_number_integer() && attempt > 0 &&
                ids.insert(id.get<std::uint64_t>()).second, diagnostic);
    }
}

} // namespace

Json beta09_candidate(const fs::path& root, std::string_view sha, const fs::path& reports,
                      const fs::path& hardening, const std::optional<Json>& github) {
    require(hex_string(sha, 40) && sha != std::string(40, '0'), "Invalid final source head");
    // This offline consistency check remains scoped to the historical High Starter candidate.
    const auto lock = historical_lock(root);
    const auto* verified_artifacts = github && !github->is_null() ? &*github : nullptr;
    if (verified_artifacts) {
        require_github(*verified_artifacts, sha);
    }
    for (const auto* image : ubuntu_images) {
        const auto* vm = archived_reports(verified_artifacts, "stage4-ubuntu-vm-validation.yml",
                                          "stage4-ubuntu-vm-" + std::string(image));
        const auto* npm = archived_reports(verified_artifacts, "build.yml", "beta08-build-audit-" + std::string(image));
        const auto provenance = candidate_report(reports, image, "beta09-os-provenance.json", sha, vm);
        const auto transport = candidate_report(reports, image, "beta08-transport-evidence.json", sha, vm);
        const auto envelope = candidate_report(reports, image, "beta09-security-envelope.json", sha, vm);
        const auto audit = candidate_report(reports, image, "beta08-build-chain-audit.json", sha, npm);
        const auto stage3 = candidate_report(reports, image, "beta09-stage3-gate.json", sha, vm);
        const auto node = candidate_report(reports, image, "beta09-systemd-node.json", sha, vm);
        require(std::ranges::all_of(stage3_proofs, [&](const auto* field) { return member(stage3, field) == true; }) &&
                std::ranges::all_of(node_proofs, [&](const auto* field) { return member(node, field) == true; }) &&
                member(stage3, "production_deployment_or_rollback_proven") == false &&
                member(node, "production_service_changed") == false, "Missing installed historical-login and isolated systemd proof");
        require(member(provenance, "npm_lock_sha256") == lock && has_public_apt_inventory(provenance, true),
                "Missing hosted Ubuntu apt/build-chain inventory");
        require(member(audit, "npm_lock_sha256") == lock, "Unbound full npm supply-chain dependencies");
        require_build_chain_audit(audit);
        const auto& compiler = member(provenance, "compiler_version");
        const auto& node_version = member(provenance, "node_version");
        require(member(transport, "npm_lock_sha256") == lock && member(envelope, "npm_lock_sha256") == lock &&
                compiler.is_string() && !compiler.get_ref<const std::string&>().empty() &&
                member(transport, "compiler_version") == compiler && member(envelope, "compiler_version") == compiler &&
                node_version.is_string() && !node_version.get_ref<const std::string&>().empty() &&
                member(transport, "node_version") == node_version && member(envelope, "node_version") == node_version &&
                member(envelope, "apt_full_installed_inventory_sha256") == provenance.at("apt_full_installed_inventory_sha256") &&
                member(envelope, "profiles") == member(transport, "profiles") &&
                member(envelope, "within_profile_regression_envelope_passed") == true &&
                member(envelope, "all_required_faults_bounded") == true &&
                member(envelope, "across_protocol_capacity_equivalence") == false &&
                member(envelope, "production_sla_or_capacity_approved") == false,
                "Unpinned or fabricated three-profile performance/drain evidence");
        for (const auto& policy : transport_policies) {
            validate_profile(member(envelope.at("profiles"), policy.profile), policy);
        }
    }
    const auto* tsan_archive = archived_reports(verified_artifacts, "beta08-hardening.yml", "tsan-evidence");
    const auto* fuzz_archive = archived_reports(verified_artifacts, "beta08-hardening.yml", "fuzz-evidence");
    const auto tsan = candidate_report(hardening, "ubuntu-24.04", "tsan-provenance.json", sha, tsan_archive);
    const auto fuzz = candidate_report(hardening, "ubuntu-24.04", "beta09-fuzz-envelope.json", sha, fuzz_archive);
    const auto& tests = member(tsan, "tests");
    const auto& runs = member(fuzz, "observed_runs");
    require(member(tsan, "result") == "passed" && member(tsan, "suite") == "beta08-tsan" && tests.is_number_integer() &&
            tests >= 8 && member(fuzz, "both_required_fuzz_checks_passed") == true &&
            member(fuzz, "distinct_fuzzer_profiles") == Json::array({"adc_parser", "adc_fragments"}) &&
            member(fuzz, "required_runs") == 2048 && runs.is_number_integer() && runs >= 2048 &&
            member(fuzz, "sanitizer_findings") == 0 && member(fuzz, "raw_inputs_exported") == false,
            "TSAN, two independent fuzz targets or sanitizer evidence missing");
    const bool independently_hashed = verified_artifacts != nullptr;
    return {{"schema", 1}, {"source_sha", sha}, {"ubuntu_images", ubuntu_images},
        {"locally_consistent_sanitized_reports", ubuntu_images.size() * 6 + 2},
        {"offline_candidate_structure_qualified", true}, {"independently_hashed_artifact_evidence_present", independently_hashed},
        {"final_github_authenticity_required", !independently_hashed}, {"physical_devices_and_native_second_client_certified", false},
        {"production_rpo_rto_or_capacity_certified", false}, {"owner_release_approval", false}, {"merge_authorized", false},
        {"production_deployment_authorized", false}, {"status", "NO-GO"}};
}
} // namespace beta_test
