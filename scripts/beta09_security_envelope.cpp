#include "ci_release_policy.hpp"

#include <iostream>

namespace {
ci_tool::Json evaluate(const std::string& sha, const std::string& image,
                       const ci_tool::Json& adc, const ci_tool::Json& https,
                       const ci_tool::Json& transport, const ci_tool::Json& fault,
                       const ci_tool::Json& provenance) {
    using namespace ci_evidence;
    using ci_release::required_apt;
    ci_tool::require(ci_tool::valid_sha(sha) && ci_tool::ubuntu_image(image),
                     "Unsupported measurement identity");
    const auto measured = ci_perf::evaluate(sha, image, adc, https);
    ci_tool::require(get(transport, "schema") == 1 && get(transport, "source_sha") == sha &&
        get(transport, "os_image") == image &&
        get(transport, "profiles") == measured.at("profiles") &&
        boolean(transport, "all_three_profiles_recomputed", true) &&
        boolean(transport, "cross_protocol_throughput_equivalent", false) &&
        boolean(transport, "production_sla_or_capacity_claim", false),
        "Fabricated or incomparable transport summary");
    const auto cases = get(fault, "case_seconds");
    const auto required = get(fault, "required_cases");
    std::set<std::string> case_names;
    if (required.is_array()) for (const auto& item : required) {
        ci_tool::require(item.is_string(), "Malformed required fault case");
        case_names.insert(item.get<std::string>());
    }
    const std::set<std::string> expected(ci_fault::required.begin(), ci_fault::required.end());
    ci_tool::require(get(fault, "schema") == 1 && get(fault, "source_sha") == sha &&
        get(fault, "os_image") == image &&
        boolean(fault, "all_required_fault_cases_passed", true) &&
        boolean(fault, "production_sla_claim", false) && case_names == expected &&
        cases.is_object() && cases.size() == expected.size(),
        "Incomplete slow-peer/half-open/drain evidence");
    for (auto it = cases.begin(); it != cases.end(); ++it)
        ci_tool::require(expected.contains(it.key()) && numeric(it.value(), 0, ci_fault::maximum_seconds),
                         "Unbounded slow-peer/drain fault duration");
    ci_tool::require(get(provenance, "schema") == 1 &&
        get(provenance, "source_sha") == sha && get(provenance, "os_image") == image &&
        get(provenance, "runner_environment") == "github-hosted" &&
        ci_release::keys_match(get(provenance, "selected_public_apt_versions"), required_apt) &&
        hex64(get(provenance, "apt_full_installed_inventory_sha256")) &&
        get(provenance, "compiler_version") == get(transport, "compiler_version") &&
        get(provenance, "node_version") == get(transport, "node_version") &&
        get(provenance, "npm_lock_sha256") == get(transport, "npm_lock_sha256") &&
        boolean(provenance, "apt_repository_snapshot_immutable", false) &&
        boolean(provenance, "fully_reproducible_os_build", false),
        "Unbound Ubuntu apt, compiler, Node or npm provenance");
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
        {"distinct_transports", Json::array({"adc", "adcs", "authenticated_https"})},
        {"windows_per_transport", ci_perf::windows},
        {"bounded_fault_case_count", ci_fault::required.size()},
        {"profiles", measured.at("profiles")},
        {"npm_lock_sha256", provenance.at("npm_lock_sha256")},
        {"apt_full_installed_inventory_sha256", provenance.at("apt_full_installed_inventory_sha256")},
        {"compiler_version", provenance.at("compiler_version")},
        {"node_version", provenance.at("node_version")},
        {"within_profile_regression_envelope_passed", true},
        {"all_required_faults_bounded", true},
        {"across_protocol_capacity_equivalence", false},
        {"production_sla_or_capacity_approved", false},
        {"physical_hardware_certified", false}};
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--root", "--sha", "--os-image", "--adc", "--https", "--transport",
             "--fault", "--provenance", "--output"});
        const auto& sha = args.at("--sha");
        ci_tool::require(ci_evidence::git_head(args.at("--root")) == sha, "Wrong checkout");
        const auto read = [&](const char* key) {
            return ci_evidence::read_json(args.at(key), 256 * 1024);
        };
        ci_tool::write_exclusive(args.at("--output"), evaluate(sha, args.at("--os-image"),
            read("--adc"), read("--https"), read("--transport"), read("--fault"),
            read("--provenance")));
        std::cout << "Three distinct hosted transport envelopes and five bounded faults qualified; no SLA\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Three-window performance, hosted provenance or fault/drain gate refused; NO-GO.\n";
        return 1;
    }
}
