#include "beta09_artifact_evidence.hpp"

#include "beta07_ci_deb.hpp"
#include "beta08_stage_evidence.hpp"
#include "beta09_stage_evidence.hpp"
#include "beta_qualification.hpp"

#include <zip.h>

#include <cmath>
#include <limits>
#include <regex>
#include <sys/stat.h>

namespace beta_test {
namespace {
constexpr std::size_t max_uncompressed = 4 * 1024 * 1024;
constexpr std::size_t max_entries = 64;
const std::set<std::string> common{
    "summary.json", "provenance.json", "beta07-supply-chain.json", "beta07-client-capabilities.json",
    "beta08-stage1-interoperability.json", "beta09-stage1-interoperability.json", "beta09-os-provenance.json",
    "disposable-db-cli-restore.json", "loopback-probes.json", "stage4-endurance.json",
    "stage4-https-endurance.json", "stage4-failure-rollback.json", "stage1-matched-recovery.json",
    "beta06-authenticated-https.json", "beta06-authenticated-gate.json", "beta06-restored-login.json",
    "beta06-previous-version-rollback.json", "beta06-integrated-chaos.json", "beta07-adc-adcs-windows.json",
    "beta07-bounded-faults.json", "beta07-dpkg-rollback.json", "beta07-transport-performance.json",
    "beta08-transport-evidence.json", "beta08-stage2-authentication.json", "timing-summary.json",
    "beta09-security-envelope.json", "beta09-systemd-node.json", "beta09-stage3-gate.json",
    "twilight-stage4-name-migration.json", "twilight-stage4-migration-gate.json",
    "twilight-stage6-preflight.json", "dc24h-rebrand-preflight.json"
};
const std::set<std::string> legacy_unbound{"loopback-probes.json", "disposable-db-cli-restore.json"};

bool flags(const Json& report, bool expected, std::initializer_list<const char*> names) {
    return std::ranges::all_of(names, [&](const auto* key) { return member(report, key) == expected; });
}

bool hex_field(const Json& report, std::string_view name) {
    const auto& field = member(report, name);
    return field.is_string() && hex_string(field.get_ref<const std::string&>(), 64);
}

std::string_view artifact_image(std::string_view name) {
    for (const std::string_view image : ubuntu_images) {
        if (name.find(image) != name.npos) {
            return image;
        }
    }
    return "ubuntu-24.04";
}

bool successful_advisory_totals(const Json& report) {
    const auto& totals = member(report, "advisory_totals");
    constexpr std::array levels{"info", "low", "moderate", "high", "critical"};
    return totals.is_object() && totals.size() == levels.size() &&
        std::ranges::all_of(levels, [&](std::string_view level) {
            const auto& count = member(totals, level);
            return count.is_number_integer() && count >= 0 &&
                ((level != "high" && level != "critical") || count == 0);
        });
}

void no_sensitive_fields(const Json& value, unsigned depth = 0) {
    require(depth <= 16, "Unbounded report nesting");
    static const std::regex forbidden(
        "password|cookie|authorization|access_token|refresh_token|totp_secret|private_key|recovery_secret|"
        "raw_sql|raw_trace|actor_id|ip_address|credential_secret", std::regex::icase);
    if (value.is_structured()) {
        require(value.size() <= 4096, "Oversized report collection");
        for (auto item = value.begin(); item != value.end(); ++item) {
            require(!value.is_object() || !std::regex_match(item.key(), forbidden), "Unreviewed sensitive report field");
            no_sensitive_fields(item.value(), depth + 1);
        }
    } else if (value.is_string()) {
        const auto& content = value.get_ref<const std::string&>();
        require(content.size() <= 8192 && content.find("-----BEGIN PRIVATE") == content.npos &&
                content.find("Authorization: Bearer ") == content.npos && content.find("Set-Cookie:") == content.npos,
                "Potential secret or raw trace in report");
    } else {
        require(!value.is_number_float() || std::isfinite(value.get<double>()), "Nonfinite report value");
    }
}

void verify_preflight(std::string_view name, const Json& report) {
    const bool twilight = name == "twilight-stage6-preflight.json";
    const auto& image = member(report, "os_image");
    const auto& files = member(report, "active_display_files_checked");
    require(member(report, "schema") == 1 && member(report, "status") == "NO-GO" &&
            member(report, "stage") == (twilight ? "twilight-stage-vi-static-preflight" : "dc24h-rebrand-static-preflight") &&
            image.is_string() && ubuntu_image(image.get_ref<const std::string&>()) &&
            (twilight ? files == 12 : files == 10 || files == 13) &&
            member(report, "github_workflows_checked") == (twilight ? 5 : 6) &&
            flags(report, true, {"active_branding_and_api_name_strict", "passkey_origin_rpid_guards_present",
                "legacy_systemd_conflict_and_marker_present", "stable_dns_service_user_and_data_paths_preserved",
                "npm_and_repository_identity_checked", "historical_high_starter_provenance_retained"}) &&
            flags(report, false, {"complete_final_sha_github_ci_verified", "artifact_zips_independently_hashed",
                "stage_v_documentation_accepted", "owner_release_acceptance_recorded",
                "release_tag_or_production_deployment_authorized"}), "Source preflight is not strict, bounded NO-GO evidence");
}

void verify_performance(const Json& report) {
    const auto& profiles = member(report, "profiles");
    require(profiles.is_object() && profiles.size() == transport_policies.size() &&
            flags(report, true, {"within_profile_regression_envelope_passed", "all_required_faults_bounded"}) &&
            flags(report, false, {"across_protocol_capacity_equivalence", "production_sla_or_capacity_approved"}),
            "Missing bounded three-transport CI envelope");
    for (const auto& policy : transport_policies) {
        const auto& row = member(profiles, policy.profile);
        const auto& windows = member(row, "windows");
        const auto& samples = member(row, "samples");
        const auto& failed = member(row, "failed_requests");
        const auto& rps = member(row, "min_success_rps");
        require(windows.is_number_integer() && windows == transport_windows && samples.is_number_integer() &&
                samples == transport_windows * policy.requests && failed.is_number_integer() && failed == 0 &&
                member(row, "ci_regression_envelope_passed") == true &&
                bounded_number(member(row, "max_observed_p99_ms"), 0, policy.max_p99) &&
                bounded_number(member(row, "max_cpu_percent_one_core"), 0, policy.max_cpu) &&
                bounded_number(member(row, "rss_growth_kib"), 0, policy.max_rss_growth) &&
                bounded_number(rps, policy.min_rps, std::numeric_limits<double>::max()),
                "Unacceptable transport samples or resource budget");
    }
}

std::string read_zip_entry(zip_t* archive, zip_uint64_t index, std::size_t size) {
    const auto close = [](zip_file_t* handle) { zip_fclose(handle); };
    std::unique_ptr<zip_file_t, decltype(close)> entry(zip_fopen_index(archive, index, 0), close);
    require(entry != nullptr, "Unreadable ZIP report");
    std::string raw(size, '\0');
    std::size_t offset = 0;
    while (offset < size) {
        const auto count = zip_fread(entry.get(), raw.data() + offset, size - offset);
        require(count > 0, "Corrupt ZIP report length or CRC");
        offset += static_cast<std::size_t>(count);
    }
    char extra = 0;
    require(zip_fread(entry.get(), &extra, 1) == 0, "Corrupt ZIP report length or CRC");
    require(zip_fclose(entry.release()) == 0, "Corrupt ZIP report");
    return raw;
}

void verify_pull(const GitHubGet& get, std::string_view sha, std::string_view repository,
                 std::string_view branch, std::uint64_t number) {
    require(number > 0, "Exact pull request number is required");
    const auto pr = get("/pulls/" + std::to_string(number));
    const auto& head = member(pr, "head");
    const auto& base = member(pr, "base");
    require(member(pr, "state") == "open" && member(head, "ref") == branch && member(head, "sha") == sha &&
            member(member(head, "repo"), "full_name") == repository && member(base, "ref") == "main" &&
            member(member(base, "repo"), "full_name") == repository, "Pull request does not point to exact current source HEAD");
}
} // namespace

ArtifactPolicy artifact_policy(std::string_view name) {
    if (name.starts_with("cpp-")) {
        return {common, {"summary.json", "provenance.json", "beta07-supply-chain.json",
                         "beta09-stage1-interoperability.json", "beta09-os-provenance.json"}};
    }
    if (name.starts_with("stage4-ubuntu-vm-")) {
        return {common, {"beta07-bounded-faults.json", "beta08-transport-evidence.json", "beta09-os-provenance.json",
                         "beta09-security-envelope.json", "beta09-systemd-node.json", "beta09-stage3-gate.json"}};
    }
    if (name.starts_with("tsan-evidence-")) {
        return {{"tsan-summary.json", "tsan-provenance.json"}, {"tsan-provenance.json"}};
    }
    if (name.starts_with("fuzz-evidence-")) {
        const std::set<std::string> names{"fuzz-smoke.json", "fuzz-fragments-smoke.json", "beta09-fuzz-envelope.json"};
        return {names, names};
    }
    for (const auto& [prefix, file] : {std::pair{"beta07-npm-audit-", "beta07-npm-audit.json"},
            std::pair{"beta08-build-audit-", "beta08-build-chain-audit.json"}, std::pair{"sanitizer-", "summary.json"}}) {
        if (name.starts_with(prefix)) {
            return {{file}, {file}};
        }
    }
    throw std::runtime_error("Unreviewed artifact family");
}

void verify_artifact_report(std::string_view name, const Json& report, bool historical) {
    if (name == "dc24h-rebrand-preflight.json" || name == "twilight-stage6-preflight.json") {
        verify_preflight(name, report);
    } else if (name == "twilight-stage4-name-migration.json") {
        require(flags(report, true, {"actual_two_distinct_package_names", "clean_old_name_install",
                "new_name_refused_without_explicit_old_purge", "failed_new_install_refused_and_old_name_restored",
                "explicit_old_to_new_migration", "legacy_install_refused_while_twilight_installed",
                "actual_new_to_old_name_rollback", "binary_and_account_admin_hashes_verified",
                "inert_package_units_not_enabled_or_active", "systemd_owner_marker_required",
                "systemd_conflict_stopped_old_without_parallel_activation", "synthetic_systemd_rollback_restored_old"}) &&
                member(report, "legacy_package") == deb::legacy_package &&
                (member(report, "twilight_package") == deb::package ||
                 member(report, "twilight_package") == "dc24h-twilight-ci-fixture") &&
                member(report, "production_deployment_or_migration_claim") == false &&
                hex_field(report, "legacy_hub_sha256") && hex_field(report, "twilight_hub_sha256") &&
                report["legacy_hub_sha256"] != report["twilight_hub_sha256"], "Unreviewed Stage IV name transition evidence");
    } else if (name == "twilight-stage4-migration-gate.json") {
        require(flags(report, true, {"two_distinct_package_names_transition_verified",
                "negative_and_failed_transition_refused_without_silent_replacement",
                "actual_old_new_old_package_and_unit_rehearsal_verified", "github_hosted_ci_only"}) &&
                member(report, "production_upgrade_or_migration_authorized") == false, "Unreviewed Stage IV transition acceptance");
    } else if (name == "beta09-os-provenance.json") {
        require(has_public_apt_inventory(report, historical) && hex_field(report, "npm_lock_sha256"),
                "Missing or exaggerated GitHub-hosted build/apt provenance");
    } else if (name == "beta07-npm-audit.json") {
        const auto& unresolved = member(report, "unreviewed_high_or_critical");
        require(flags(report, true, {"production_dependencies_audited"}) &&
                flags(report, false, {"raw_advisories_exported", "production_release_approved"}) &&
                unresolved.is_number_integer() && unresolved == 0 && successful_advisory_totals(report),
                "Missing successful production dependency audit");
    } else if (name == "beta08-build-chain-audit.json") {
        require_build_chain_audit(report);
        require(hex_field(report, "npm_lock_sha256") && successful_advisory_totals(report),
                "Missing audited lockfile or invalid build-chain advisory totals");
    } else if (name == "beta09-security-envelope.json") {
        verify_performance(report);
    } else if (name == "beta09-stage3-gate.json") {
        require(flags(report, true, {"beta_0_9_9_old_installed_cpp_auth_browser_verified",
                "beta_0_9_10_private_dirfd_regressions_required_in_unit_job",
                "beta_0_9_11_hmac_six_component_recovery_verified", "beta_0_9_12_actual_systemd_cpp_and_node_ci_verified"}) &&
                member(report, "production_deployment_or_rollback_proven") == false,
                "Missing genuine old-binary recovery and authentication evidence");
    } else if (name == "beta09-systemd-node.json") {
        require(flags(report, true, {"compiled_node_production_only_dependencies", "actual_systemd_start_restart_stop",
                "unprivileged_systemd_service", "loopback_only_listener", "private_owner_only_five_file_state",
                "hardened_systemd_unit_properties"}) && member(report, "production_service_changed") == false,
                "Incomplete isolated Node systemd lifecycle evidence");
    } else if (name == "beta09-fuzz-envelope.json") {
        const auto& observed = member(report, "observed_runs");
        require(member(report, "both_required_fuzz_checks_passed") == true &&
                member(report, "distinct_fuzzer_profiles") == Json::array({"adc_parser", "adc_fragments"}) &&
                member(report, "required_runs") == 2048 && observed.is_number_integer() && observed >= 2048 &&
                member(report, "sanitizer_findings") == 0 && member(report, "raw_inputs_exported") == false,
                "Incomplete bounded dual fuzz profiles");
    } else if (name == "tsan-provenance.json") {
        const auto& tests = member(report, "tests");
        require(member(report, "result") == "passed" && member(report, "suite") == "beta08-tsan" &&
                tests.is_number_integer() && tests >= 8, "TSAN evidence missing required routing/concurrency cases");
    }
}

Json inspect_artifact(std::string_view bytes, const Json& artifact, std::string_view sha, bool historical) {
    const auto& digest = member(artifact, "digest");
    const auto& name = member(artifact, "name");
    require(!bytes.empty() && bytes.size() <= artifact_max_archive && hex_string(sha, 40) &&
            member(artifact, "size_in_bytes") == bytes.size() && digest.is_string() && name.is_string() &&
            digest == "sha256:" + sha256(bytes), "Missing ZIP bytes or GitHub artifact SHA-256 mismatch");
    const auto& artifact_name = name.get_ref<const std::string&>();
    const auto policy = artifact_policy(artifact_name);
    const auto image = artifact_image(artifact_name);
    const auto source = zip_source_buffer_create(bytes.data(), bytes.size(), 0, nullptr);
    require(source != nullptr, "Cannot read artifact ZIP source");
    std::unique_ptr<zip_t, decltype(&zip_discard)> archive(zip_open_from_source(source, ZIP_RDONLY | ZIP_CHECKCONS, nullptr),
                                                          zip_discard);
    if (!archive) {
        zip_source_free(source);
        throw std::runtime_error("Malformed artifact ZIP");
    }
    const auto entries = zip_get_num_entries(archive.get(), 0);
    require(entries > 0 && entries <= static_cast<zip_int64_t>(max_entries), "Missing or excessive archive entries");
    std::set<std::string> seen;
    std::size_t total = 0, unbound = 0;
    Json report_sha256 = Json::object();
    for (zip_uint64_t index = 0; index < static_cast<zip_uint64_t>(entries); ++index) {
        zip_stat_t stat{};
        constexpr auto fields = ZIP_STAT_NAME | ZIP_STAT_SIZE | ZIP_STAT_COMP_SIZE | ZIP_STAT_ENCRYPTION_METHOD;
        zip_uint8_t system = 0;
        zip_uint32_t attributes = 0;
        require(zip_stat_index(archive.get(), index, ZIP_FL_ENC_STRICT, &stat) == 0 && (stat.valid & fields) == fields &&
                zip_file_get_external_attributes(archive.get(), index, 0, &system, &attributes) == 0,
                "Corrupt archive member metadata");
        const std::string filename(stat.name);
        require(policy.allowed.contains(filename) && seen.insert(filename).second &&
                stat.encryption_method == ZIP_EM_NONE && ((attributes >> 16) & S_IFMT) != S_IFLNK &&
                stat.size > 0 && stat.size <= artifact_max_entry && stat.comp_size > 0 && stat.size <= stat.comp_size * 100,
                "Unreviewed path, symlink, unbounded ZIP member or raw report");
        total += static_cast<std::size_t>(stat.size);
        require(total <= max_uncompressed, "Excessive decompressed report bytes");
        const auto raw = read_zip_entry(archive.get(), index, static_cast<std::size_t>(stat.size));
        const auto report = Json::parse(raw,
            [](int depth, Json::parse_event_t, const Json&) {
                require(depth <= 17, "Unbounded report nesting");
                return true;
            });
        require(report.is_object() && member(report, "schema") == 1, "Malformed redacted report");
        require(!report.contains("os_image") || report.at("os_image") == image,
                "Wrong Ubuntu image inside genuine ZIP bytes");
        bool bound = false;
        for (const auto* identity : {"source_sha", "commit_sha", "head_sha"}) {
            if (report.contains(identity)) {
                require(report[identity] == sha, "Wrong source head inside genuine ZIP bytes");
                bound = true;
            }
        }
        if (!bound) {
            require(legacy_unbound.contains(filename), "Redacted report lacks exact-head identity");
            ++unbound;
        }
        no_sensitive_fields(report);
        verify_artifact_report(filename, report, historical);
        report_sha256[filename] = sha256(raw);
    }
    require(std::ranges::includes(seen, policy.required), "Missing mandatory redacted report from GitHub archive");
    return {{"reports", seen.size()}, {"uncompressed_bytes", total}, {"legacy_unbound_reports", unbound},
            {"report_sha256", std::move(report_sha256)}};
}

Json artifact_evidence(const GitHubGet& get, const ArtifactDownload& download, std::string_view sha,
                       std::string_view mode, std::string_view repository, std::string_view branch,
                       std::uint64_t pr_number) {
    require(hex_string(sha, 40) && sha != std::string(40, '0') &&
            (repository == historical_repository || repository == twilight_repository), "Invalid repository or final source SHA");
    std::string_view event = "push";
    if (mode == "twilight-pr") {
        require(repository == twilight_repository && !branch.empty(), "Twilight PR requires explicit repository and branch");
        event = "pull_request";
    } else if (mode == "pr" || mode == "fix-pass") {
        require(repository == historical_repository && branch.empty() && pr_number == 0,
                "Historical PR/fix-pass evidence belongs to source repository");
        branch = mode == "pr" ? beta09_branch : fix_pass_branch;
        if (mode == "pr") {
            event = "pull_request";
            pr_number = historical_pr;
        }
    } else {
        require(mode == "main" && branch.empty() && pr_number == 0, "Main mode must verify immutable main push");
        branch = "main";
    }
    if (event == "pull_request") {
        verify_pull(get, sha, repository, branch, pr_number);
    }
    std::size_t count = 0, size = 0, reports = 0, unbound = 0;
    Json report_sha256 = Json::object();
    const auto metadata = github_evidence(get, sha, branch, event, repository, [&](const Json& artifact) {
        const auto data = download(artifact["id"].get<std::uint64_t>());
        auto inspected = inspect_artifact(data, artifact, sha, repository == historical_repository);
        report_sha256[artifact.at("name").get_ref<const std::string&>()] = std::move(inspected.at("report_sha256"));
        ++count;
        size += data.size();
        reports += inspected["reports"].get<std::size_t>();
        unbound += inspected["legacy_unbound_reports"].get<std::size_t>();
    });
    if (event == "pull_request") {
        verify_pull(get, sha, repository, branch, pr_number);
    }
    Json runs = Json::object();
    for (const auto& [workflow, item] : metadata.at("verified_workflows").items()) {
        runs[workflow] = {{"id", item["run_id"]}, {"attempt", item["attempt"]}};
    }
    return {{"schema", 1}, {"source_sha", sha}, {"mode", mode}, {"branch", branch}, {"repository", repository},
            {"github_api_metadata_verified", true}, {"downloaded_artifact_count", count}, {"verified_zip_bytes", size},
            {"redacted_reports_parsed", reports}, {"legacy_reports_without_embedded_sha", unbound},
            {"artifact_sha256_independently_verified", true}, {"raw_credentials_exported", false},
            {"owner_release_approval", false}, {"merge_authorized", false}, {"production_deployment_authorized", false},
            {"workflow_run_ids", runs}, {"report_sha256", std::move(report_sha256)}};
}
} // namespace beta_test
