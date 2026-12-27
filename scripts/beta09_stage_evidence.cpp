#include "beta09_stage_evidence.hpp"

#include "beta08_stage_evidence.hpp"
#include "beta_evidence.hpp"
#include "beta_qualification.hpp"

#include <fstream>
#include <regex>
#include <sstream>

namespace beta_test {
namespace {

template <typename Keys>
bool exact_keys(const Json& value, const Keys& keys) {
    return value.is_object() && value.size() == keys.size() &&
        std::ranges::all_of(keys, [&](const auto& key) { return value.contains(key); });
}

} // namespace

Json read_beta09_report(const fs::path& path, std::optional<std::string_view> expected_sha256) {
    require(fs::is_regular_file(path), "Missing beta 0.9 report");
    const auto size = fs::file_size(path);
    require(size > 0 && size <= 256 * 1024, "Empty or oversized beta 0.9 report");
    std::ifstream input(path, std::ios::binary);
    std::string bytes(static_cast<std::size_t>(size), '\0');
    require(input.read(bytes.data(), static_cast<std::streamsize>(bytes.size())) &&
            input.peek() == std::char_traits<char>::eof() && input.eof() && !input.bad(),
            "Cannot read bounded beta 0.9 report");
    require(!expected_sha256 || sha256(bytes) == *expected_sha256,
            "Candidate report differs from independently verified GitHub ZIP entry");
    return Json::parse(bytes);
}

bool beta09_report_matches(const Json& report, std::string_view sha, std::string_view image) {
    return member(report, "schema") == 1 && member(report, "source_sha") == sha && member(report, "os_image") == image;
}

bool has_public_apt_inventory(const Json& report, bool allow_historical) {
    const auto& digest = member(report, "apt_full_installed_inventory_sha256");
    const auto& packages = member(report, "selected_public_apt_versions");
    // The original High Starter collector predates the native libcurl verifier.
    const bool historical = allow_historical && packages.is_object() && !packages.contains("libcurl4-openssl-dev") &&
        packages.size() == required_apt.size() - 1 && std::ranges::all_of(required_apt, [&](std::string_view name) {
            return name == "libcurl4-openssl-dev" || packages.contains(name);
        });
    return member(report, "runner_environment") == "github-hosted" &&
        member(report, "apt_repository_snapshot_immutable") == false &&
        member(report, "fully_reproducible_os_build") == false &&
        (historical || exact_keys(packages, required_apt)) &&
        std::ranges::all_of(packages, [](const Json& value) {
            return value.is_string() && !value.get_ref<const std::string&>().empty();
        }) &&
        digest.is_string() && hex_string(digest.get_ref<const std::string&>(), 64);
}

Json beta09_os_provenance(const fs::path& root, std::string_view sha, std::string_view checkout, std::string_view image,
                          std::string_view os_version, const Json& runner, std::string_view raw_apt,
                          const ToolchainVersions& versions) {
    require(hex_string(sha, 40) && sha != std::string(40, '0') && sha == checkout && ubuntu_image(image) &&
            image.substr(7) == os_version && member(runner, "GITHUB_ACTIONS") == "true" &&
            member(runner, "RUNNER_ENVIRONMENT") == "github-hosted" && member(runner, "RUNNER_OS") == "Linux",
            "Wrong-head, non-hosted or wrong Ubuntu image");
    static const std::regex version(R"(v?[0-9]+\.[0-9]+(\.[0-9]+)?([+._~-][A-Za-z0-9.+_~-]+)?)");
    for (const auto* value : {&versions.compiler, &versions.node, &versions.npm, &versions.cmake}) {
        require(std::regex_match(*value, version), "Missing pinned compiler/Node/npm/CMake version");
    }
    require(!raw_apt.empty() && raw_apt.size() <= 1024 * 1024, "Missing or oversized Ubuntu package inventory");
    static const std::regex row(R"(([A-Za-z0-9][A-Za-z0-9.+:_-]{0,100})\t([A-Za-z0-9][A-Za-z0-9.+:~_-]{0,120}))");
    std::map<std::string, std::string> inventory;
    std::istringstream input{std::string(raw_apt)};
    for (std::string line; std::getline(input, line);) {
        if (line.ends_with('\r')) {
            line.pop_back();
        }
        std::smatch entry;
        require(std::regex_match(line, entry, row) && inventory.emplace(entry[1], entry[2]).second,
                "Malformed or duplicate apt package/version entry");
        require(inventory.size() <= 5000, "Unbounded native Ubuntu package inventory");
    }
    Json selected = Json::object();
    for (const auto* required : required_apt) {
        const auto qualified_prefix = std::string(required) + ':';
        for (const auto& [name, value] : inventory) {
            if (name == required || name.starts_with(qualified_prefix)) {
                require(!selected.contains(required), "Ambiguous native Ubuntu build dependency");
                selected[required] = value;
            }
        }
        require(selected.contains(required), "Missing native Ubuntu build dependency");
    }
    std::string canonical;
    for (const auto& [name, value] : inventory) {
        canonical += name + '\t' + value + '\n';
    }
    const auto locked = supply_inventory(root, sha, image, checkout);
    const auto& actions = locked.at("pinned_actions");
    std::string action_lines;
    for (const auto& action : actions) {
        action_lines += action.get_ref<const std::string&>() + '\n';
    }
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image}, {"runner_environment", "github-hosted"},
        {"compiler_version", versions.compiler}, {"node_version", versions.node}, {"npm_version", versions.npm},
        {"cmake_version", versions.cmake}, {"npm_lock_sha256", locked.at("npm_lock_sha256")},
        {"npm_locked_package_count", locked.at("npm_transitive_locked_packages")},
        {"pinned_actions_sha256", sha256(action_lines)}, {"pinned_actions_count", actions.size()},
        {"apt_full_installed_inventory_sha256", sha256(canonical)}, {"apt_installed_package_count", inventory.size()},
        {"selected_public_apt_versions", selected}, {"apt_repository_snapshot_immutable", false},
        {"fully_reproducible_os_build", false}, {"runtime_and_build_chain_advisories_checked_separately", true},
        {"production_attestation", false}, {"owner_release_approval", false}};
}

Json beta09_security_envelope(std::string_view sha, std::string_view image, const Json& adc, const Json& https,
                              const Json& transport, const Json& faults, const Json& provenance) {
    const auto measured = ubuntu_performance(sha, image, adc, https);
    require(beta09_report_matches(transport, sha, image) && member(transport, "profiles") == measured.at("profiles") &&
            member(transport, "all_three_profiles_recomputed") == true &&
            member(transport, "cross_protocol_throughput_equivalent") == false &&
            member(transport, "production_sla_or_capacity_claim") == false,
            "Fabricated or incomparable transport profile summary");
    const auto& cases = member(faults, "required_cases");
    const auto& durations = member(faults, "case_seconds");
    const std::set<std::string> expected(bounded_cases.begin(), bounded_cases.end());
    require(beta09_report_matches(faults, sha, image) && member(faults, "all_required_fault_cases_passed") == true &&
            member(faults, "production_sla_claim") == false && cases.is_array() &&
            cases.get<std::set<std::string>>() == expected && exact_keys(durations, bounded_cases),
            "Incomplete slow-peer/half-open/drain fault cases");
    for (const auto& duration : durations) {
        require(bounded_number(duration, 0, 240), "Unbounded or nonfinite slow-peer/drain fault duration");
    }
    require(beta09_report_matches(provenance, sha, image) && has_public_apt_inventory(provenance) &&
            provenance.contains("compiler_version") && provenance.contains("node_version") &&
            provenance.contains("npm_lock_sha256") &&
            provenance.at("compiler_version") == member(transport, "compiler_version") &&
            provenance.at("node_version") == member(transport, "node_version") &&
            provenance.at("npm_lock_sha256") == member(transport, "npm_lock_sha256"),
            "Unbound compiler/Node/npm/Ubuntu apt provenance");
    Json profiles = Json::array();
    for (const auto& policy : transport_policies) {
        profiles.push_back(policy.profile);
    }
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image}, {"distinct_transports", profiles},
        {"windows_per_transport", transport_windows}, {"bounded_fault_case_count", bounded_cases.size()},
        {"profiles", measured.at("profiles")}, {"npm_lock_sha256", provenance.at("npm_lock_sha256")},
        {"apt_full_installed_inventory_sha256", provenance.at("apt_full_installed_inventory_sha256")},
        {"compiler_version", provenance.at("compiler_version")}, {"node_version", provenance.at("node_version")},
        {"within_profile_regression_envelope_passed", true}, {"all_required_faults_bounded", true},
        {"across_protocol_capacity_equivalence", false}, {"production_sla_or_capacity_approved", false},
        {"physical_hardware_certified", false}};
}

const std::map<std::string, std::vector<std::string>> beta09_patch_cases{
    {"0.9.1", {"adc.ncdc", "adcs.ncdc", "adc.capabilities.ncdc", "adcs.capabilities.ncdc",
        "adc.sup.ncdc", "adc.inf.ncdc", "adc.identity.ncdc", "accounts.adc_authentication.process"}},
    {"0.9.2", {"accounts.adc_authentication.process"}},
    {"0.9.3", {"adc.sch.process", "adc.res.process", "adc.ctm.process", "adc.rcm.process",
        "adc.transfererrors.ncdc", "adcs.transfererrors.ncdc"}},
    {"0.9.4", {"adcs.tls_security.process", "adcs.process", "adcs.ctm.adcs.ncdc", "adcs.rcm.adcs.ncdc"}}
};

Json beta09_stage1(const fs::path& junit, const Json& ncdc, std::string_view sha, std::string_view image) {
    const auto prior = beta08_stage1(junit, ncdc, sha, image);
    std::set<std::string> required;
    for (const auto& [_, names] : beta09_patch_cases) {
        required.insert(names.begin(), names.end());
    }
    const auto actual = junit_states(junit, required);
    Json patches = Json::object();
    for (const auto& [patch, names] : beta09_patch_cases) {
        for (const auto& name : names) {
            require(actual.contains(name) && actual.at(name) == "passed", "Missing, skipped or failed CTest case: " + name);
        }
        patches[patch] = {{"state", "process_cases_passed"}, {"tests", names}};
    }
    const auto& clients = prior.at("additional_native_clients");
    require(prior.at("result") == "passed" &&
            std::ranges::all_of(clients, [](const auto& client) { return member(client, "state") == "not_executed"; }),
            "An unexecuted external client was represented as successful");
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
        {"scope", "synthetic GitHub-hosted Ubuntu with real pinned ncdc; not hardware or production certification"},
        {"primary_executed_client", {{"name", "ncdc"}, {"version", prior.at("ncdc_package_version")},
            {"package_sha256", prior.at("ncdc_package_sha256")}, {"executable_sha256", prior.at("ncdc_executable_sha256")}}},
        {"additional_clients", {
            {"DC++", {{"state", "not_executed"}, {"reason", "native Windows binary not in hosted Ubuntu fixture"}}},
            {"AirDC++", {{"state", "not_executed"}, {"reason", "no pinned executable process fixture"}}},
            {"EiskaltDC++", {{"state", "candidate_only"},
                {"reason", "Ubuntu daemon executable, ADC/ADCS compatibility not yet exercised by a pinned process fixture"}}}}},
        {"patches", patches}, {"limitations", {"independent second client not executed",
            "restart-only account snapshot; no live SQL revocation",
            "same-host transport cases cannot qualify external NAT reachability",
            "client-side hostname/SNI trust; no claim of server-side SNI allowlist"}},
        {"stage1_complete", false}, {"result", "partial_evidence_only"}};
}

Json beta09_stage3(const fs::path& dpkg, const fs::path& node, std::string_view sha, std::string_view image) {
    require(hex_string(sha, 40) && ubuntu_image(image), "Stage III gate requires exact SHA and hosted Ubuntu image");
    const auto dpkg_report = read_beta09_report(dpkg);
    const auto node_report = read_beta09_report(node);
    require(beta09_report_matches(dpkg_report, sha, image) && beta09_report_matches(node_report, sha, image),
            "Stage III evidence is not bound to the checked-out head and OS");
    require(std::ranges::all_of(dpkg_proofs, [&](const auto* field) { return member(dpkg_report, field) == true; }) &&
            std::ranges::all_of(node_proofs, [&](const auto* field) { return member(node_report, field) == true; }),
            "Stage III evidence lacks a required executed proof");
    require(member(dpkg_report, "production_package_or_rollback_claim") == false &&
            member(node_report, "production_service_changed") == false, "Stage III proof must remain disposable CI-only");
    Json result{{"schema", 1}, {"source_sha", sha}, {"os_image", image}, {"production_deployment_or_rollback_proven", false}};
    for (const auto* field : stage3_proofs) {
        result[field] = true;
    }
    return result;
}
} // namespace beta_test
