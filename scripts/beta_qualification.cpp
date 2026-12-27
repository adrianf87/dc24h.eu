#include "beta_qualification.hpp"
#include "beta_evidence.hpp"

#include <cmath>

namespace beta_test {
namespace {
constexpr auto candidate = "beta-0.7.20";
constexpr auto package_version = "0.7.20";
constexpr double max_fault_seconds = 240;
constexpr std::array candidate_reports{"beta07-supply-chain.json", "beta07-npm-audit.json",
    "beta07-transport-performance.json", "beta07-bounded-faults.json", "beta07-dpkg-rollback.json",
    "stage1-matched-recovery.json", "beta06-integrated-chaos.json"};

template <typename Keys>
bool exact_keys(const Json& value, const Keys& keys) {
    return value.is_object() && value.size() == std::size(keys) &&
           std::all_of(std::begin(keys), std::end(keys), [&value](auto key) { return value.contains(key); });
}

bool true_fields(const Json& value) {
    return std::all_of(value.begin(), value.end(), [](const Json& field) { return field == true; });
}

bool nonnegative(const Json& value) {
    return bounded_number(value, 0, std::numeric_limits<double>::max());
}

void validate_candidate_checkout(const fs::path& checkout) {
    constexpr std::array metadata{
        std::pair{"CMakeLists.txt", "set(DC24H_VERSION \"beta-0.7.20\")"},
        std::pair{"webadmin/src/lib/status.ts", "WEBADMIN_VERSION = \"beta-0.7.20\""},
        std::pair{"README.md", "Current development version: beta-0.7.20"},
        std::pair{"CHANGELOG.md", candidate},
        std::pair{"doc/us/BETA_0.7_STAGE_V.md", "NO-GO"},
        std::pair{"doc/pl/BETA_0.7_STAGE_V.md", "NO-GO"},
    };
    for (const auto& [file, text] : metadata) {
        require(read_file(checkout / file).find(text) != std::string::npos, "Unaligned final-candidate metadata or risk document");
    }
    const auto package = Json::parse(read_file(checkout / "webadmin/package.json"));
    const auto lock = Json::parse(read_file(checkout / "webadmin/package-lock.json"));
    const auto& locked = member(member(lock, "packages"), "");
    require(member(package, "version") == package_version && member(lock, "version") == package_version &&
            member(locked, "version") == package_version && member(package, "name") == member(lock, "name") &&
            member(package, "name") == member(locked, "name"), "Unaligned npm release-candidate metadata");
}

void validate_supply_report(const Json& supply, std::string_view lock_hash) {
    const auto& rows = member(supply, "sbom_components");
    const auto& pins = member(supply, "pinned_actions");
    require(rows.is_array() && !rows.empty() && member(supply, "npm_lock_sha256") == lock_hash &&
            member(supply, "npm_transitive_locked_packages") == rows.size() &&
            member(supply, "npm_registry_integrity_entries") == rows.size() &&
            pins.is_array() && !pins.empty() && std::all_of(pins.begin(), pins.end(), action_pin),
            "Invalid npm/action supply-chain provenance");
    for (const auto& row : rows) {
        constexpr std::array fields{"package", "version", "integrity_sha256"};
        const auto& name = member(row, "package");
        const auto& hash = member(row, "integrity_sha256");
        require(exact_keys(row, fields) && name.is_string() && !name.get_ref<const std::string&>().empty() &&
                npm_version(member(row, "version")) && hash.is_string() &&
                hex_string(hash.get_ref<const std::string&>(), 64), "Invalid npm/action supply-chain provenance");
    }
}

void transport_bounds(const Json& summary, const TransportPolicy& policy, double max_rps) {
    require(member(summary, "windows") == transport_windows &&
            member(summary, "samples") == transport_windows * policy.requests &&
            member(summary, "failed_requests") == 0 && member(summary, "ci_regression_envelope_passed") == true &&
            bounded_number(member(summary, "max_observed_p99_ms"), 0, policy.max_p99) &&
            bounded_number(member(summary, "min_success_rps"), policy.min_rps, max_rps) &&
            bounded_number(member(summary, "max_cpu_percent_one_core"), 0, policy.max_cpu) &&
            bounded_number(member(summary, "rss_growth_kib"), 0, policy.max_rss_growth),
            "Missing or impossible numeric transport benchmark evidence");
}

struct Resources {
    double before;
    double after;
    double cpu;
};

Resources resources(const Json& row, bool https) {
    if (!https) {
        const auto& before = member(row, "target_rss_before_kib");
        const auto& after = member(row, "target_rss_after_kib");
        const auto& cpu = member(row, "target_cpu_mean_percent_one_core");
        require(nonnegative(before) && nonnegative(after) && nonnegative(cpu) && before > 0 && after > 0 &&
                member(row, "target") == "127.0.0.1 only" && row.value("error_kinds", Json::object()) == Json::object(),
                "Unsafe or incomplete native transport observation");
        return {before.get<double>(), after.get<double>(), cpu.get<double>()};
    }
    constexpr std::array processes{"account_admin", "gateway", "apache"};
    const auto& cpu = member(row, "cpu_mean_percent_one_core");
    const auto& before = member(row, "rss_before_kib");
    const auto& after = member(row, "rss_after_kib");
    const auto& per_process = member(row, "cpu_mean_percent_one_core_by_process");
    require(exact_keys(before, processes) && exact_keys(after, processes) &&
            exact_keys(per_process, processes) && nonnegative(cpu), "Missing C++/Node/Apache resource observation");
    Resources total{0, 0, cpu.get<double>()};
    double cpu_sum = 0;
    for (const auto* name : processes) {
        require(nonnegative(before.at(name)) && before.at(name) > 0 &&
                nonnegative(after.at(name)) && after.at(name) > 0 && nonnegative(per_process.at(name)),
                "Invalid C++/Node/Apache resource reading");
        total.before += before.at(name).get<double>();
        total.after += after.at(name).get<double>();
        cpu_sum += per_process.at(name).get<double>();
    }
    require(std::isfinite(total.before) && std::isfinite(total.after) && std::abs(total.cpu - cpu_sum) <= 0.005,
            "Contradictory C++/Node/Apache resource measurements");
    return total;
}

Json transport_profile(const Json& windows, const TransportPolicy& policy) {
    constexpr double unlimited = std::numeric_limits<double>::max();
    require(windows.is_array() && windows.size() == transport_windows, "Exactly three measurement windows are required");
    const bool https = std::string_view(policy.profile) == "authenticated_https";
    double max_p99 = 0, min_rps = unlimited, max_cpu = 0, min_rss = unlimited, max_rss = 0;
    for (std::size_t i = 0; i < windows.size(); ++i) {
        const auto& row = windows.at(i);
        require(member(row, "schema") == 1 && member(row, "requests").is_number_integer() &&
                row.at("requests") == policy.requests && member(row, "success").is_number_integer() &&
                row.at("success") == policy.requests && member(row, "failure").is_number_integer() &&
                row.at("failure") == 0 && member(row, "concurrency") == policy.concurrency &&
                row.value("production_sla_claim", Json(false)) == false, "Incomparable or failed measurement window");
        if (https) {
            require(member(row, "window") == i + 1 && member(row, "rate_limit_safe_batch_spacing_ms") == 2200,
                    "Incomparable HTTPS measurement window");
        } else {
            require(member(row, "profile") == policy.profile && member(row, "configured_rate_per_second") == 8 &&
                    member(row, "capacity_claim") == false, "Incomparable native measurement window");
        }
        for (const auto* field : {"p50_ms", "p95_ms", "p99_ms", "elapsed_seconds", "successful_requests_per_second"}) {
            require(nonnegative(member(row, field)), "Invalid numeric latency/throughput");
        }
        const auto& samples = member(row, "latency_samples_ms");
        require(samples.is_array() && samples.size() == static_cast<std::size_t>(policy.requests) &&
                std::all_of(samples.begin(), samples.end(), nonnegative) && std::is_sorted(samples.begin(), samples.end()),
                "Percentiles require complete sorted measured latencies");
        for (const auto& [key, fraction] : std::array{std::pair{"p50_ms", 0.50}, std::pair{"p95_ms", 0.95},
                                                      std::pair{"p99_ms", 0.99}}) {
            const auto index = static_cast<std::size_t>(std::ceil(policy.requests * fraction)) - 1;
            const auto measured = std::round(samples.at(index).get<double>() * 1000) / 1000;
            require(std::abs(row.at(key).get<double>() - measured) <= 0.005,
                    "Percentiles are not backed by matching measured latencies");
        }
        const auto seconds = row.at("elapsed_seconds").get<double>();
        const auto rps = row.at("successful_requests_per_second").get<double>();
        const auto expected = policy.requests / seconds;
        require(seconds > 0 && rps > 0 && std::isfinite(expected) && row.at("p50_ms") <= row.at("p95_ms") &&
                row.at("p95_ms") <= row.at("p99_ms") && seconds >= samples.back().get<double>() / 1000 &&
                std::abs(rps - expected) <= std::max(0.005, std::max(rps, expected) * 0.02),
                "Inconsistent percentile or successful RPS");
        const auto usage = resources(row, https);
        min_rss = std::min(min_rss, usage.before);
        max_rss = std::max(max_rss, usage.after);
        max_cpu = std::max(max_cpu, usage.cpu);
        max_p99 = std::max(max_p99, row.at("p99_ms").get<double>());
        min_rps = std::min(min_rps, rps);
    }
    const Json summary{{"windows", transport_windows}, {"samples", transport_windows * policy.requests},
        {"max_observed_p99_ms", max_p99}, {"min_success_rps", min_rps}, {"max_cpu_percent_one_core", max_cpu},
        {"rss_growth_kib", std::max(0.0, max_rss - min_rss)}, {"failed_requests", 0}, {"ci_regression_envelope_passed", true}};
    transport_bounds(summary, policy, unlimited);
    return summary;
}
} // namespace

const std::set<StageJob>& stage1_jobs() {
    static const auto required = [] {
        std::set<StageJob> jobs;
        for (const auto* image : ubuntu_images) {
            jobs.emplace("cpp", image, "Debug");
            jobs.emplace("cpp", image, "Release");
            jobs.emplace("webadmin", image, "browser");
            jobs.emplace("vm", image, "integrated");
            jobs.emplace("codeql", image, "cpp-typescript");
        }
        jobs.emplace("sanitizer", "ubuntu-24.04", "address");
        jobs.emplace("sanitizer", "ubuntu-24.04", "undefined");
        return jobs;
    }();
    return required;
}

bool bounded_number(const Json& value, double minimum, double maximum) {
    if (!value.is_number()) {
        return false;
    }
    const auto number = value.get<double>();
    return std::isfinite(number) && number >= minimum && number <= maximum;
}

bool evidence_matches(const Json& report, std::string_view sha, std::string_view image, std::string_view filename) {
    if (member(report, "schema") != 1 || member(report, "source_sha") != sha) {
        return false;
    }
    if (filename != "stage1-matched-recovery.json" || report.contains("os_image")) {
        return member(report, "os_image") == image;
    }
    // Older matched recovery reports recorded Ubuntu's PRETTY_NAME.
    const auto legacy = report.find("ubuntu");
    if (!ubuntu_image(image) || legacy == report.end() || !legacy->is_string()) {
        return false;
    }
    const auto prefix = "Ubuntu " + std::string(image.substr(std::string_view("ubuntu-").size()));
    auto label = std::string_view(legacy->get_ref<const std::string&>());
    if (!label.starts_with(prefix)) {
        return false;
    }
    label.remove_prefix(prefix.size());
    constexpr std::string_view suffix = " LTS";
    if (!label.ends_with(suffix)) {
        return false;
    }
    label.remove_suffix(suffix.size());
    return label.empty() || (label.size() > 1 && label.front() == '.' &&
                             label.find_first_not_of("0123456789", 1) == label.npos);
}

void require_matched_v11_recovery(const Json& report) {
    const auto& schema = member(report, "mariadb_schema");
    const auto& private_files = member(report, "paired_private_files");
    require(schema.is_number_integer() && schema == 11 && private_files.is_number_integer() && private_files == 5 &&
            member(report, "matched_restore_completed") == true && member(report, "fresh_rollback_completed") == true &&
            member(report, "fresh_destination_preflight_before_each_restore") == true &&
            member(report, "production_sla_claim") == false, "Incomplete five-store recovery with MariaDB schema v11");
}

Json stage1_completion(const Json& manifest, std::string_view sha) {
    constexpr std::array manifest_keys{"schema", "head_sha", "patches", "jobs", "artifacts", "version"};
    require(exact_keys(manifest, manifest_keys) && member(manifest, "schema") == 1 && hex_string(sha, 40) &&
            member(manifest, "head_sha") == sha && member(manifest, "version") == candidate,
            "Missing final exact-head beta-0.7.20 qualification");
    const auto& patches = manifest.at("patches");
    require(patches.is_object() && patches.size() == 20 && true_fields(patches),
            "Stage 1 must verify all 20 patches on one head");
    for (int i = 1; i <= 20; ++i) {
        require(patches.contains("0.7." + std::to_string(i)), "Missing exact-head patch");
    }
    const auto& jobs = manifest.at("jobs");
    auto remaining = stage1_jobs();
    require(jobs.is_array() && jobs.size() == remaining.size(), "Incomplete exact-head CI matrix");
    for (const auto& job : jobs) {
        constexpr std::array job_keys{"kind", "os_image", "configuration", "head_sha", "status", "conclusion", "run_id"};
        require(exact_keys(job, job_keys) && job.at("kind").is_string() && job.at("os_image").is_string() &&
                job.at("configuration").is_string(), "Invalid CI job proof");
        const StageJob identity{job.at("kind").get<std::string>(), job.at("os_image").get<std::string>(),
                                job.at("configuration").get<std::string>()};
        require(remaining.erase(identity) == 1 && job.at("head_sha") == sha && job.at("status") == "completed" &&
                job.at("conclusion") == "success" && job.at("run_id").is_number_integer() && job.at("run_id") >= 1,
                "Pending, failed, skipped, duplicate or wrong-head job");
    }
    const auto& artifacts = manifest.at("artifacts");
    require(exact_keys(artifacts, stage1_artifacts) && true_fields(artifacts),
            "Missing mandatory real-process acceptance evidence");
    return {{"schema", 1}, {"source_sha", sha}, {"hosted_ubuntu_images", ubuntu_images},
            {"accepted_patches", patches.size()}, {"successful_required_jobs", jobs.size()},
            {"accepted_evidence_categories", artifacts.size()}, {"stage1_ci_complete", true}, {"stage2_complete", false},
            {"five_post_stage_fix_passes_complete", false}, {"merge_authorized", false}, {"production_deployment_authorized", false}};
}

Json ubuntu_performance(std::string_view sha, std::string_view image, const Json& adc, const Json& https) {
    require(hex_string(sha, 40) && ubuntu_image(image) && evidence_matches(adc, sha, image) &&
            evidence_matches(https, sha, image), "Wrong-head or wrong-image performance evidence");
    const auto& native = member(adc, "windows");
    constexpr std::array profiles{"adc", "adcs"};
    require(exact_keys(native, profiles), "Incomplete transport profile matrix");
    Json result = Json::object();
    for (const auto& policy : transport_policies) {
        const auto& windows = std::string_view(policy.profile) == "authenticated_https" ? member(https, "beta07_three_windows")
                                                                                      : native.at(policy.profile);
        result[policy.profile] = transport_profile(windows, policy);
    }
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image}, {"profiles", result},
            {"within_profile_windows_comparable", true}, {"across_protocol_rps_directly_comparable", false},
            {"production_capacity_or_sla_claim", false}};
}

Json release_candidate(const Json& manifest, std::string_view sha, const fs::path& reports, const fs::path& checkout) {
    const auto stage = stage1_completion(manifest, sha);
    validate_candidate_checkout(checkout);
    const auto lock_hash = file_sha256(checkout / "webadmin/package-lock.json");
    for (const auto* image : ubuntu_images) {
        std::map<std::string_view, Json> evidence;
        for (const auto* name : candidate_reports) {
            const auto path = reports / image / name;
            require(fs::is_regular_file(path) && fs::file_size(path) <= 262144, "Missing or oversized final-head report");
            auto report = Json::parse(read_file(path));
            require(evidence_matches(report, sha, image, name), "Wrong-head or malformed final-head report");
            evidence.emplace(name, std::move(report));
        }
        validate_supply_report(evidence.at("beta07-supply-chain.json"), lock_hash);
        const auto& audit = evidence.at("beta07-npm-audit.json");
        const auto& counts = member(audit, "advisory_totals");
        require(member(audit, "production_dependencies_audited") == true && counts.is_object() &&
                member(counts, "high") == 0 && member(counts, "critical") == 0 &&
                member(audit, "unreviewed_high_or_critical") == 0 && member(audit, "raw_advisories_exported") == false,
                "Production dependency advisory gate missing");
        const auto& transport = evidence.at("beta07-transport-performance.json");
        const auto& profiles = member(transport, "profiles");
        constexpr std::array names{"adc", "adcs", "authenticated_https"};
        require(exact_keys(profiles, names) && member(transport, "within_profile_windows_comparable") == true &&
                member(transport, "production_capacity_or_sla_claim") == false, "Incomparable or missing three-transport windows");
        for (const auto& policy : transport_policies) {
            transport_bounds(profiles.at(policy.profile), policy, 10000);
        }
        const auto& faults = evidence.at("beta07-bounded-faults.json");
        const auto& times = member(faults, "case_seconds");
        require(member(faults, "all_required_fault_cases_passed") == true && member(faults, "production_sla_claim") == false &&
                member(faults, "read_only_aggregate_evidence") == true && member(faults, "required_cases") == Json(bounded_cases) &&
                member(faults, "case_terminal_bound_seconds") == max_fault_seconds && exact_keys(times, bounded_cases) &&
                std::all_of(times.begin(), times.end(), [](const auto& v) { return bounded_number(v, 0, max_fault_seconds); }),
                "Incomplete bounded exhaustion evidence");
        const auto& dpkg = evidence.at("beta07-dpkg-rollback.json");
        require(member(dpkg, "actual_dpkg_installed_upgrade_downgrade") == true &&
                member(dpkg, "fresh_sql_and_five_store_preflight_succeeded") == true &&
                member(dpkg, "production_package_or_rollback_claim") == false, "Incomplete disposable package rollback");
        require_matched_v11_recovery(evidence.at("stage1-matched-recovery.json"));
        const auto& chaos = evidence.at("beta06-integrated-chaos.json");
        require(member(chaos, "ci_regression_gate_passed") == true && member(chaos, "production_claim") == false,
                "Integrated chaos evidence incomplete");
    }
    return {{"schema", 1}, {"source_sha", sha}, {"images", ubuntu_images},
            {"required_jobs_declared_completed", stage.at("successful_required_jobs")},
            {"mandatory_redacted_reports_checked", candidate_reports.size() * ubuntu_images.size()},
            {"offline_evidence_structure_complete", true}, {"github_run_authenticity_independently_verified", false},
            {"owner_acceptance_required", true}, {"merge_authorized", false}, {"production_deployment_authorized", false}};
}
} // namespace beta_test
