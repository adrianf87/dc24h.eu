#pragma once

#include "ci_evidence_policy.hpp"

namespace ci_stage1 {
using ci_evidence::Json;
constexpr std::array images{"ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"};
constexpr std::array categories{
    "ncdc_matrix", "real_passkey", "matched_six_store", "installed_dpkg_rollback",
    "three_transport_windows", "bounded_exhaustion", "npm_advisories",
    "action_lock_provenance", "risk_register", "pl_runbook"};

inline Json evaluate(const Json& document, const std::string& sha) {
    using namespace ci_evidence;
    ci_tool::require(exact_keys(document,
        {"schema", "head_sha", "patches", "jobs", "artifacts", "version"}) &&
        get(document, "schema") == 1 && sha40(get(document, "head_sha")) &&
        get(document, "head_sha") == sha &&
        get(document, "version") == "beta-0.7.20",
        "Missing final exact-head beta-0.7.20 qualification");
    const auto patches = get(document, "patches");
    ci_tool::require(patches.is_object() && patches.size() == 20,
                     "Stage 1 must verify all 20 patches on one head");
    for (int i = 1; i <= 20; ++i)
        ci_tool::require(boolean(patches, ("0.7." + std::to_string(i)).c_str(), true),
                         "Stage 1 must verify all 20 patches on one head");
    std::set<std::tuple<std::string, std::string, std::string>> required;
    for (const char* image : images) {
        for (const char* configuration : {"Debug", "Release"})
            required.emplace("cpp", image, configuration);
        required.emplace("webadmin", image, "browser");
        required.emplace("vm", image, "integrated");
        required.emplace("codeql", image, "cpp-typescript");
    }
    required.emplace("sanitizer", "ubuntu-24.04", "address");
    required.emplace("sanitizer", "ubuntu-24.04", "undefined");
    const auto jobs = get(document, "jobs");
    ci_tool::require(jobs.is_array() && jobs.size() == required.size(),
                     "Incomplete exact-head CI matrix");
    std::set<std::tuple<std::string, std::string, std::string>> seen;
    for (const auto& job : jobs) {
        ci_tool::require(exact_keys(job, {"kind", "os_image", "configuration",
            "head_sha", "status", "conclusion", "run_id"}), "Invalid CI job proof");
        const auto identity = std::make_tuple(str(get(job, "kind")),
            str(get(job, "os_image")), str(get(job, "configuration")));
        ci_tool::require(required.contains(identity) && seen.insert(identity).second &&
            get(job, "head_sha") == sha && get(job, "status") == "completed" &&
            get(job, "conclusion") == "success" && integer(get(job, "run_id"), 1),
            "Pending, failed, skipped, duplicate or wrong-head job");
    }
    const auto artifacts = get(document, "artifacts");
    ci_tool::require(artifacts.is_object() && artifacts.size() == categories.size(),
                     "Missing mandatory real-process acceptance evidence");
    for (const char* category : categories)
        ci_tool::require(boolean(artifacts, category, true),
                         "Missing mandatory real-process acceptance evidence");
    return {{"schema", 1}, {"source_sha", sha}, {"hosted_ubuntu_images", images},
            {"accepted_patches", 20}, {"successful_required_jobs", required.size()},
            {"accepted_evidence_categories", categories.size()}, {"stage1_ci_complete", true},
            {"stage2_complete", false}, {"five_post_stage_fix_passes_complete", false},
            {"merge_authorized", false}, {"production_deployment_authorized", false}};
}
} // namespace ci_stage1
