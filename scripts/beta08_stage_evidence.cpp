#include "beta08_stage_evidence.hpp"

#include "beta_evidence.hpp"
#include "beta_qualification.hpp"

#include <regex>

namespace beta_test {
namespace {
constexpr std::array candidate_reports{
    "beta07-supply-chain.json", "beta07-transport-performance.json", "beta08-transport-evidence.json",
    "beta08-build-chain-audit.json", "beta07-bounded-faults.json", "beta07-dpkg-rollback.json",
    "stage1-matched-recovery.json", "beta06-integrated-chaos.json"
};

bool identifies(const Json& report, std::string_view sha, std::string_view image) {
    return member(report, "schema") == 1 && member(report, "source_sha") == sha &&
        (image.empty() || member(report, "os_image") == image);
}

Json candidate_report(const fs::path& base, std::string_view image, std::string_view name, std::string_view sha) {
    const auto path = base / image / name;
    require(fs::is_regular_file(path) && fs::file_size(path) <= 262144, "Missing or oversized candidate report");
    auto report = Json::parse(read_file(path));
    require(identifies(report, sha, name == "stage1-matched-recovery.json" ? "" : image),
            "Wrong-head, wrong-image or malformed candidate report");
    return report;
}
} // namespace

const std::map<std::string, std::vector<std::string>> beta08_patch_cases{
    {"0.8.1", {"adc.ncdc", "adcs.ncdc", "adc.capabilities.ncdc", "adcs.capabilities.ncdc"}},
    {"0.8.2", {"adc.login.process", "accounts.adc_authentication.process", "adc.sup.ncdc", "adc.inf.ncdc", "adc.identity.ncdc"}},
    {"0.8.3", {"adc.sch.process", "adc.ctm.process", "adc.rcm.process", "adc.activepassive.ncdc", "adcs.activepassive.ncdc",
               "adc.searchsecurity.ncdc", "adcs.searchsecurity.ncdc", "adc.transferlimits.ncdc", "adcs.transferlimits.ncdc",
               "adc.transfererrors.ncdc", "adcs.transfererrors.ncdc"}},
    {"0.8.4", {"adcs.process", "adcs.tls_security.process", "adc.ctm.adcs.ncdc", "adcs.ctm.adcs.ncdc",
               "adc.rcm.adcs.ncdc", "adcs.rcm.adcs.ncdc"}}
};

Json beta08_stage1(const fs::path& junit, const Json& previous, std::string_view sha, std::string_view image) {
    require(hex_string(sha, 40) && ubuntu_image(image), "Invalid source SHA or Ubuntu image");
    require(identifies(previous, sha, image) && member(previous, "result") == "passed" &&
            member(previous, "git_checkout_head_verified") == true, "Missing or wrong-head independent client evidence");
    std::set<std::string> required;
    for (const auto& [_, name] : client_capabilities) {
        required.insert(name);
    }
    for (const auto& [_, names] : beta08_patch_cases) {
        required.insert(names.begin(), names.end());
    }
    const auto cases = junit_states(junit, required);
    const auto& client = member(previous, "client");
    const auto verified = client_evidence(client, cases, image, sha, sha);
    require(member(previous, "capabilities") == verified["capabilities"], "Missing or forged client capability inventory");
    Json patches = Json::object();
    for (const auto& [patch, names] : beta08_patch_cases) {
        for (const auto& name : names) {
            require(cases.contains(name) && cases.at(name) == "passed", "Stage I required CTest case missing/failed: " + name);
        }
        patches[patch] = {{"state", "passed"}, {"tests", names}};
    }
    const Json untested{{"state", "not_executed"}, {"version", nullptr},
        {"reason", "no version-pinned executable and process CTest evidence on this hosted image"}};
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
            {"scope", "synthetic GitHub-hosted Ubuntu; not physical client or production certification"},
            {"ncdc_package_version", client["version"]}, {"ncdc_executable_sha256", client["executable_sha256"]},
            {"ncdc_package_sha256", client["package_sha256"]}, {"patches", patches}, {"result", "passed"},
            {"additional_native_clients", {{"DC++", untested}, {"AirDC++", untested}}}};
}

Json beta08_stage2(const Json& restore, const Json& auth, const fs::path& browser,
                   std::string_view sha, std::string_view image) {
    require(hex_string(sha, 40) && sha != std::string(40, '0') && ubuntu_image(image), "Invalid source SHA or Ubuntu image");
    require(identifies(restore, sha, image) && member(restore, "evidence") == "fresh-mariadb-five-store-real-reauth" &&
            member(restore, "production_recovery_claim") == false &&
            std::ranges::all_of(restore_flags, [&](const auto* key) { return member(restore, key) == true; }),
            "Missing or wrong-head browser and matched recovery evidence");
    require(identifies(auth, sha, image) && member(auth, "ci_regression_gate_passed") == true &&
            member(auth, "production_capacity_claim") == false, "Missing or wrong-head C++/Node/Apache authentication");
    require(fs::is_regular_file(browser) && fs::file_size(browser) <= 1048576, "Missing or oversized browser JUnit");
    const auto cases = junit_states(browser, {browser_cases.begin(), browser_cases.end()}, true);
    for (const auto* name : browser_cases) {
        require(cases.contains(name) && cases.at(name) == "passed", "Missing or unsuccessful browser JUnit case");
    }
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
            {"evidence", "isolated-chromium-and-matched-cpp-node-mariadb-private-restore"},
            {"required_browser_cases", browser_cases.size()}, {"restored_private_components", 5}, {"mariadb_schema", 11},
            {"ci_regression_gate_passed", true}, {"physical_authenticator_tested", false},
            {"offline_catalog_authenticity_proven", false}, {"production_recovery_claim", false}};
}

Json beta08_transport(std::string_view sha, std::string_view image, std::string_view adc, std::string_view https,
                      const Json& summary, std::string_view compiler, std::string_view node, std::string_view lock_digest) {
    const std::regex version(R"([0-9]+\.[0-9]+(\.[0-9]+)?([.-][A-Za-z0-9.]+)?)");
    const auto node_version = node.find_first_not_of('v');
    require(std::regex_match(compiler.begin(), compiler.end(), version) && node_version != node.npos &&
            std::regex_match(node.begin() + static_cast<std::ptrdiff_t>(node_version), node.end(), version) &&
            hex_string(lock_digest, 64), "Missing locked build/dependency identity");
    const auto recomputed = ubuntu_performance(sha, image, Json::parse(adc), Json::parse(https));
    require(recomputed == summary, "Transport summary does not reproduce raw three-window measurements");
    Json policy = Json::object();
    for (const auto& item : transport_policies) {
        policy[item.profile] = {{"requests", item.requests}, {"concurrency", item.concurrency},
            {"p99_ceiling_ms", item.max_p99}, {"min_rps", item.min_rps},
            {"max_cpu_percent_one_core", item.max_cpu}, {"max_rss_growth_kib", static_cast<int>(item.max_rss_growth)}};
    }
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image}, {"build_type", "Release"},
            {"compiler_version", compiler}, {"node_version", node}, {"npm_lock_sha256", lock_digest},
            {"adc_window_input_sha256", sha256(adc)}, {"https_window_input_sha256", sha256(https)},
            {"benchmark_policy_sha256", sha256(policy.dump())}, {"profiles", recomputed["profiles"]},
            {"failed_requests", 0}, {"all_three_profiles_recomputed", true},
            {"cross_protocol_throughput_equivalent", false}, {"production_sla_or_capacity_claim", false}};
}

void require_build_chain_audit(const Json& audit) {
    const auto& unresolved = member(audit, "unreviewed_high_or_critical");
    require(member(audit, "runtime_and_build_chain_audited") == true &&
            member(audit, "scope_enforced_by_invoking_npm") == true && unresolved.is_number_integer() && unresolved == 0 &&
            member(audit, "dependency_exceptions") == Json::array() && member(audit, "raw_advisories_exported") == false,
            "Unreviewed runtime or build-chain advisories");
}

Json beta08_candidate(const fs::path& checkout, std::string_view sha, const fs::path& reports, const fs::path& hardening) {
    require(hex_string(sha, 40), "Missing exact source head");
    const std::pair<const char*, const char*> fragments[]{
        {"CMakeLists.txt", "project(dc24h VERSION 0.8.20"}, {"CMakeLists.txt", "set(DC24H_VERSION \"beta-0.8.20\")"},
        {"webadmin/src/lib/status.ts", "WEBADMIN_VERSION = \"beta-0.8.20\""},
        {"webadmin/tests/remote-incident-journal.test.ts", "version: \"beta-0.8.20\""},
        {"README.md", "Current development version: beta-0.8.20"},
        {"doc/README.md", "Current development version: beta-0.8.20"}, {"CHANGELOG.md", "beta-0.8.17–beta-0.8.20"},
        {"doc/us/BETA_0.8_STAGE_V.md", "NO-GO"}, {"doc/pl/BETA_0.8_STAGE_V.md", "NO-GO"}
    };
    for (const auto& [path, fragment] : fragments) {
        require(read_file(checkout / path).find(fragment) != std::string::npos, "Missing or false release-candidate metadata");
    }
    const auto package = Json::parse(read_file(checkout / "webadmin/package.json"));
    const auto raw_lock = read_file(checkout / "webadmin/package-lock.json");
    const auto lock = Json::parse(raw_lock);
    const auto& entry = member(member(lock, "packages"), "");
    const auto& name = member(package, "name");
    require(name.is_string() && member(package, "version") == "0.8.20" && member(lock, "version") == "0.8.20" &&
            member(entry, "version") == "0.8.20" && member(lock, "name") == name && member(entry, "name") == name,
            "Unaligned npm candidate identity");
    const auto digest = sha256(raw_lock);
    for (const auto* image : ubuntu_images) {
        std::map<std::string_view, Json> content;
        for (const auto* report : candidate_reports) {
            content.emplace(report, candidate_report(reports, image, report, sha));
        }
        const auto& supply = content.at("beta07-supply-chain.json");
        const auto& pins = member(supply, "pinned_actions");
        require(member(supply, "npm_lock_sha256") == digest && pins.is_array() && !pins.empty(),
                "Dependency/action provenance does not match source");
        const auto& audit = content.at("beta08-build-chain-audit.json");
        require(member(audit, "npm_lock_sha256") == digest, "Wrong npm lock in build-chain audit");
        require_build_chain_audit(audit);
        const auto& transport = content.at("beta08-transport-evidence.json");
        const auto& profiles = member(transport, "profiles");
        require(member(transport, "all_three_profiles_recomputed") == true &&
                profiles == member(content.at("beta07-transport-performance.json"), "profiles") &&
                member(transport, "npm_lock_sha256") == digest && member(transport, "cross_protocol_throughput_equivalent") == false &&
                member(transport, "production_sla_or_capacity_claim") == false, "Missing reproducible transport evidence");
        for (const auto& policy : transport_policies) {
            const auto& row = member(profiles, policy.profile);
            require(member(row, "windows") == transport_windows && member(row, "samples") == transport_windows * policy.requests &&
                    member(row, "failed_requests") == 0 && member(row, "ci_regression_envelope_passed") == true &&
                    bounded_number(member(row, "max_observed_p99_ms"), 0, policy.max_p99), "Incomplete bounded transport samples");
        }
        const auto& fault = content.at("beta07-bounded-faults.json");
        require(member(fault, "all_required_fault_cases_passed") == true && member(fault, "production_sla_claim") == false &&
                member(content.at("beta07-dpkg-rollback.json"), "actual_dpkg_installed_upgrade_downgrade") == true &&
                member(content.at("stage1-matched-recovery.json"), "matched_restore_completed") == true &&
                member(content.at("beta06-integrated-chaos.json"), "ci_regression_gate_passed") == true,
                "Incomplete recovery/package/chaos checks");
    }
    const auto tsan = candidate_report(hardening, "ubuntu-24.04", "tsan-provenance.json", sha);
    const auto fuzz = candidate_report(hardening, "ubuntu-24.04", "fuzz-smoke.json", sha);
    require(member(tsan, "result") == "passed" && member(tsan, "suite") == "beta08-tsan" &&
            member(tsan, "tests").is_number_integer() && member(tsan, "tests") >= 3 &&
            member(fuzz, "all_required_fuzz_checks_passed") == true && member(fuzz, "observed_runs").is_number() &&
            member(fuzz, "observed_runs") >= 1024 && member(fuzz, "sanitizer_findings") == 0 &&
            member(fuzz, "raw_traces_uploaded") == false, "TSAN/fuzz missing, unsupported or incomplete");
    return {{"schema", 1}, {"source_sha", sha}, {"ubuntu_images", ubuntu_images},
            {"locally_consistent_redacted_reports", ubuntu_images.size() * candidate_reports.size() + 2},
            {"offline_structure_qualified", true}, {"authenticated_github_api_verification_still_required", true},
            {"owner_release_approval", false}, {"merge_authorized", false}, {"production_deployment_authorized", false}};
}
} // namespace beta_test
