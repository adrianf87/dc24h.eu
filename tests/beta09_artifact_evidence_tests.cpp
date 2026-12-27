#include "beta08_github_fixture.hpp"
#include "beta09_artifact_evidence.hpp"
#include "beta09_stage_evidence.hpp"

#include <zip.h>

#include <sys/stat.h>

using namespace beta_test;

namespace {
using Files = std::map<std::string, std::string>;

std::string zipped(const Files& files, std::string_view link = {}) {
    const TestDirectory directory("beta09-artifact");
    const auto path = directory.path / "archive.zip";
    std::unique_ptr<zip_t, decltype(&zip_discard)> writer(zip_open(path.c_str(), ZIP_CREATE | ZIP_EXCL, nullptr), zip_discard);
    require(writer != nullptr, "Cannot create local ZIP fixture");
    for (const auto& [name, raw] : files) {
        const auto source = zip_source_buffer(writer.get(), raw.data(), raw.size(), 0);
        require(source != nullptr, "Cannot initialize ZIP fixture entry");
        const auto index = zip_file_add(writer.get(), name.c_str(), source, ZIP_FL_ENC_UTF_8);
        if (index < 0) {
            zip_source_free(source);
            throw std::runtime_error("Cannot add ZIP fixture entry");
        }
        const auto entry = static_cast<zip_uint64_t>(index);
        require(zip_set_file_compression(writer.get(), entry, ZIP_CM_DEFLATE, 6) == 0, "Cannot compress ZIP fixture entry");
        if (name == link) {
            require(zip_file_set_external_attributes(writer.get(), entry, 0, ZIP_OPSYS_UNIX,
                    static_cast<zip_uint32_t>(S_IFLNK | 0777) << 16) == 0, "Cannot set link metadata on ZIP fixture");
        }
    }
    require(zip_close(writer.get()) == 0, "Cannot finish ZIP fixture");
    writer.release();
    return read_file(path);
}

Json safe_report(std::string_view name) {
    Json report{{"schema", 1}, {"source_sha", evidence_sha}, {"redacted", true}};
    if (name == "beta09-os-provenance.json") {
        Json apt = Json::object();
        for (const auto* package : required_apt) {
            apt[package] = "1.0";
        }
        report.update(Json{{"runner_environment", "github-hosted"}, {"fully_reproducible_os_build", false},
            {"apt_repository_snapshot_immutable", false}, {"selected_public_apt_versions", apt},
            {"apt_full_installed_inventory_sha256", std::string(64, 'c')}, {"npm_lock_sha256", std::string(64, 'd')}});
    } else if (name == "beta07-npm-audit.json" || name == "beta08-build-chain-audit.json") {
        report.update(Json{{"unreviewed_high_or_critical", 0}, {"raw_advisories_exported", false},
            {"production_release_approved", false}, {"advisory_totals", {{"info", 0}, {"low", 1},
                {"moderate", 0}, {"high", 0}, {"critical", 0}}}});
        if (name == "beta07-npm-audit.json") {
            report["production_dependencies_audited"] = true;
        } else {
            report.update(Json{{"runtime_and_build_chain_audited", true}, {"scope_enforced_by_invoking_npm", true},
                {"dependency_exceptions", Json::array()}, {"npm_lock_sha256", std::string(64, 'd')}});
        }
    } else if (name == "beta09-security-envelope.json") {
        Json profiles = Json::object();
        for (const auto& policy : transport_policies) {
            profiles[policy.profile] = {{"windows", 3}, {"samples", 3 * policy.requests}, {"failed_requests", 0},
                {"ci_regression_envelope_passed", true}, {"max_observed_p99_ms", 12.0}, {"min_success_rps", 8.0},
                {"max_cpu_percent_one_core", 10.0}, {"rss_growth_kib", 1024.0}};
        }
        report.update(Json{{"profiles", profiles}, {"within_profile_regression_envelope_passed", true},
            {"all_required_faults_bounded", true}, {"across_protocol_capacity_equivalence", false},
            {"production_sla_or_capacity_approved", false}});
    } else if (name == "beta09-fuzz-envelope.json") {
        report.update(Json{{"both_required_fuzz_checks_passed", true}, {"distinct_fuzzer_profiles", {"adc_parser", "adc_fragments"}},
            {"required_runs", 2048}, {"observed_runs", 2048}, {"sanitizer_findings", 0}, {"raw_inputs_exported", false}});
    } else if (name == "tsan-provenance.json") {
        report.update(Json{{"result", "passed"}, {"suite", "beta08-tsan"}, {"tests", 8}});
    } else if (name == "beta09-stage3-gate.json") {
        report.update(Json{{"beta_0_9_9_old_installed_cpp_auth_browser_verified", true},
            {"beta_0_9_10_private_dirfd_regressions_required_in_unit_job", true},
            {"beta_0_9_11_hmac_six_component_recovery_verified", true}, {"beta_0_9_12_actual_systemd_cpp_and_node_ci_verified", true},
            {"production_deployment_or_rollback_proven", false}});
    } else if (name == "beta09-systemd-node.json") {
        report.update(Json{{"compiled_node_production_only_dependencies", true}, {"actual_systemd_start_restart_stop", true},
            {"unprivileged_systemd_service", true}, {"loopback_only_listener", true}, {"private_owner_only_five_file_state", true},
            {"hardened_systemd_unit_properties", true}, {"production_service_changed", false}});
    }
    return report;
}

Files required_reports(std::string_view artifact) {
    Files files;
    auto image = "ubuntu-24.04";
    for (const auto* candidate : ubuntu_images) {
        if (artifact.find(candidate) != artifact.npos) {
            image = candidate;
        }
    }
    for (const auto& name : artifact_policy(artifact).required) {
        auto report = safe_report(name);
        report["os_image"] = image;
        files.emplace(name, report.dump());
    }
    return files;
}

Json artifact_metadata(std::string_view artifact, const std::string& bytes) {
    return {{"name", artifact}, {"size_in_bytes", bytes.size()}, {"digest", "sha256:" + sha256(bytes)}};
}

struct EvidenceFixture {
    explicit EvidenceFixture(std::string_view mode)
        : branch(mode == "pr" ? beta09_branch : mode == "fix-pass" ? fix_pass_branch :
                 mode == "twilight-pr" ? twilight_branch : "main"),
          repository(mode == "twilight-pr" ? twilight_repository : historical_repository),
          event(mode == "pr" || mode == "twilight-pr" ? "pull_request" : "push"),
          pr_number(mode == "twilight-pr" ? 17 : historical_pr), data(github_fixture(branch, event, repository)) {
        if (event == "pull_request") {
            data[pull_endpoint()] = {{"state", "open"}, {"head", {{"ref", branch}, {"sha", evidence_sha},
                {"repo", {{"full_name", repository}}}}}, {"base", {{"ref", "main"}, {"repo", {{"full_name", repository}}}}}};
        }
        for (const auto& run : data.at(runs_endpoint(evidence_sha)).at("workflow_runs")) {
            for (auto& artifact : data.at(artifacts_endpoint(run["id"].get<std::uint64_t>())).at("artifacts")) {
                const auto& name = artifact["name"].get_ref<const std::string&>();
                auto bytes = zipped(required_reports(name));
                artifact.update(artifact_metadata(name, bytes));
                archives.emplace(artifact["id"].get<std::uint64_t>(), std::move(bytes));
            }
        }
    }

    std::string pull_endpoint() const { return "/pulls/" + std::to_string(pr_number); }
    Json check(std::string_view mode, std::uint64_t pr = 17) const {
        return artifact_evidence([&](const std::string& path) { return data.at(path); },
            [&](std::uint64_t id) { return archives.at(id); }, evidence_sha, mode, repository,
            mode == "twilight-pr" ? branch : "", mode == "twilight-pr" ? pr : 0);
    }
    std::string_view branch, repository, event;
    int pr_number;
    Json data;
    std::map<std::uint64_t, std::string> archives;
};

void check_preflights() {
    Json historical{{"schema", 1}, {"source_sha", evidence_sha}, {"os_image", "ubuntu-22.04"},
        {"stage", "dc24h-rebrand-static-preflight"}, {"status", "NO-GO"},
        {"active_display_files_checked", 13}, {"github_workflows_checked", 6},
        {"active_branding_and_api_name_strict", true}, {"passkey_origin_rpid_guards_present", true},
        {"legacy_systemd_conflict_and_marker_present", true}, {"stable_dns_service_user_and_data_paths_preserved", true},
        {"npm_and_repository_identity_checked", true}, {"historical_high_starter_provenance_retained", true},
        {"complete_final_sha_github_ci_verified", false}, {"artifact_zips_independently_hashed", false},
        {"stage_v_documentation_accepted", false}, {"owner_release_acceptance_recorded", false},
        {"release_tag_or_production_deployment_authorized", false}};
    auto twilight = historical;
    twilight.update(Json{{"stage", "twilight-stage-vi-static-preflight"}, {"active_display_files_checked", 12},
                         {"github_workflows_checked", 5}});
    auto archived = historical;
    archived["active_display_files_checked"] = 10;
    verify_artifact_report("dc24h-rebrand-preflight.json", archived);
    for (const auto& [name, report, other] : {
            std::tuple{"dc24h-rebrand-preflight.json", historical, twilight},
            std::tuple{"twilight-stage6-preflight.json", twilight, historical}}) {
        require(artifact_policy("cpp-").allowed.contains(name));
        verify_artifact_report(name, report);
        const Json changes{{"stage", other["stage"]}, {"active_display_files_checked", other["active_display_files_checked"]},
            {"github_workflows_checked", other["github_workflows_checked"]}, {"status", "GO"},
            {"owner_release_acceptance_recorded", true}, {"complete_final_sha_github_ci_verified", true},
            {"passkey_origin_rpid_guards_present", false}};
        for (const auto& [field, value] : changes.items()) {
            auto damaged = report;
            damaged[field] = value;
            rejects([&] { verify_artifact_report(name, damaged); }, "NO-GO");
        }
    }
}

void check_archives() {
    const auto inspect = [](const Files& files, std::string_view artifact, std::string_view link = "") {
        const auto bytes = zipped(files, link);
        return inspect_artifact(bytes, artifact_metadata(artifact, bytes), evidence_sha);
    };
    constexpr auto sanitizer = "sanitizer-address-101-1";
    const auto base = safe_report("summary.json");
    require(inspect({{"summary.json", base.dump()}}, sanitizer)["reports"] == 1);
    const auto assert_bad = [&](std::string name, std::string payload, std::string_view link = "") {
        rejects([&] { inspect({{std::move(name), std::move(payload)}}, sanitizer, link); });
    };
    assert_bad("../summary.json", base.dump());
    assert_bad("summary.json", base.dump(), "summary.json");
    assert_bad("other.json", base.dump());
    auto altered = base;
    altered["password"] = "synthetic field";
    assert_bad("summary.json", altered.dump());
    altered = base;
    altered["source_sha"] = std::string(40, 'b');
    assert_bad("summary.json", altered.dump());
    assert_bad("summary.json", "{\"schema\":1,\"source_sha\":\"" + evidence_sha + "\",\"duration\":1e999}");
    altered = base;
    altered["very_large"] = std::string(artifact_max_entry + 1, 'x');
    assert_bad("summary.json", altered.dump());
    altered["very_large"] = std::string(32768, 'x');
    assert_bad("summary.json", altered.dump());

    auto duplicate = zipped({{"summary.json", base.dump()}, {"summarx.json", base.dump()}});
    for (auto at = duplicate.find("summarx.json"); at != duplicate.npos; at = duplicate.find("summarx.json", at + 12)) {
        duplicate.replace(at, 12, "summary.json");
    }
    rejects([&] { inspect_artifact(duplicate, artifact_metadata(sanitizer, duplicate), evidence_sha); });

    constexpr auto vm = "stage4-ubuntu-vm-ubuntu-24.04-901-1";
    const auto required = required_reports(vm);
    require(required.contains("beta09-stage3-gate.json") && required.contains("beta09-systemd-node.json"));
    auto mismatched = required;
    auto provenance = Json::parse(required.at("beta09-os-provenance.json"));
    provenance["os_image"] = "ubuntu-22.04";
    mismatched["beta09-os-provenance.json"] = provenance.dump();
    rejects([&] { inspect(mismatched, vm); }, "Wrong Ubuntu image");
    provenance["os_image"] = "ubuntu-24.04";
    provenance.at("selected_public_apt_versions").erase("libcurl4-openssl-dev");
    mismatched["beta09-os-provenance.json"] = provenance.dump();
    const auto historical = zipped(mismatched);
    rejects([&] { inspect_artifact(historical, artifact_metadata(vm, historical), evidence_sha); }, "apt provenance");
    const auto verified = inspect_artifact(historical, artifact_metadata(vm, historical), evidence_sha, true);
    require(verified.at("report_sha256").at("beta09-os-provenance.json") == sha256(provenance.dump()));

    for (const auto* audit : {"beta07-npm-audit.json", "beta08-build-chain-audit.json"}) {
        auto report = safe_report(audit);
        report["advisory_totals"]["high"] = 1;
        rejects([&] { verify_artifact_report(audit, report); });
    }
    for (const auto& [name, field] : {std::pair{"beta09-stage3-gate.json", "beta_0_9_9_old_installed_cpp_auth_browser_verified"},
                                     std::pair{"beta09-systemd-node.json", "actual_systemd_start_restart_stop"}}) {
        auto files = required;
        auto invalid = safe_report(name);
        invalid[field] = false;
        files[name] = invalid.dump();
        rejects([&] { inspect(files, vm); });
        files.erase(name);
        rejects([&] { inspect(files, vm); }, "Missing mandatory");
    }
    auto legacy = required;
    legacy["loopback-probes.json"] = R"({"schema":1})";
    require(inspect(legacy, vm)["legacy_unbound_reports"] == 1);

    Json migration = base;
    migration.update(Json{{"actual_two_distinct_package_names", true}, {"clean_old_name_install", true},
        {"new_name_refused_without_explicit_old_purge", true}, {"failed_new_install_refused_and_old_name_restored", true},
        {"explicit_old_to_new_migration", true}, {"legacy_install_refused_while_twilight_installed", true},
        {"actual_new_to_old_name_rollback", true}, {"binary_and_account_admin_hashes_verified", true},
        {"inert_package_units_not_enabled_or_active", true}, {"systemd_owner_marker_required", true},
        {"systemd_conflict_stopped_old_without_parallel_activation", true}, {"synthetic_systemd_rollback_restored_old", true},
        {"legacy_package", "dc24h-high-starter-ci-fixture"}, {"twilight_package", "dc24h-ci-fixture"},
        {"legacy_hub_sha256", std::string(64, 'c')}, {"twilight_hub_sha256", std::string(64, 'd')},
        {"production_deployment_or_migration_claim", false}});
    Json gate = base;
    gate.update(Json{{"two_distinct_package_names_transition_verified", true},
        {"negative_and_failed_transition_refused_without_silent_replacement", true},
        {"actual_old_new_old_package_and_unit_rehearsal_verified", true}, {"github_hosted_ci_only", true},
        {"production_upgrade_or_migration_authorized", false}});
    for (auto [name, report, field] : {
            std::tuple{"twilight-stage4-name-migration.json", migration, "actual_two_distinct_package_names"},
            std::tuple{"twilight-stage4-migration-gate.json", gate, "two_distinct_package_names_transition_verified"}}) {
        auto files = required;
        files[name] = report.dump();
        require(inspect(files, vm)["reports"] == files.size());
        report[field] = false;
        files[name] = report.dump();
        rejects([&] { inspect(files, vm); }, "Stage IV");
    }
}

void check_github_artifacts() {
    EvidenceFixture pr("pr");
    const auto result = pr.check("pr");
    require(result["downloaded_artifact_count"] == 19 && result["artifact_sha256_independently_verified"] == true &&
            result["legacy_reports_without_embedded_sha"] == 0 && result["owner_release_approval"] == false &&
            result["merge_authorized"] == false);
    auto wrong = pr;
    wrong.data[pr.pull_endpoint()]["head"]["sha"] = std::string(40, 'b');
    rejects([&] { wrong.check("pr"); }, "Pull request");
    wrong = pr;
    wrong.archives.begin()->second += "changed";
    rejects([&] { wrong.check("pr"); }, "SHA-256 mismatch");
    wrong = pr;
    wrong.archives.begin()->second.clear();
    rejects([&] { wrong.check("pr"); }, "Missing ZIP bytes");
    EvidenceFixture main("main");
    require(main.check("main")["mode"] == "main");
    main.data["/branches/main"]["commit"]["sha"] = std::string(40, 'c');
    rejects([&] { main.check("main"); }, "current development branch HEAD");
    const EvidenceFixture fix("fix-pass");
    const auto fix_result = fix.check("fix-pass");
    require(fix_result["branch"] == fix_pass_branch && fix_result["workflow_run_ids"].contains("beta09-stage4-storage.yml") &&
            fix_result["merge_authorized"] == false);

    const EvidenceFixture twilight("twilight-pr");
    const auto reviewed = twilight.check("twilight-pr");
    require(reviewed["branch"] == twilight_branch && reviewed["repository"] == twilight_repository &&
            reviewed["downloaded_artifact_count"] == 19 && reviewed["owner_release_approval"] == false);
    const Json head_changes{{"sha", std::string(40, 'b')}, {"ref", "rebrand/unreviewed"},
                            {"repo", {{"full_name", historical_repository}}}};
    for (const auto& [key, value] : head_changes.items()) {
        auto forged = twilight;
        forged.data[forged.pull_endpoint()]["head"][key] = value;
        rejects([&] { forged.check("twilight-pr"); }, "Pull request");
    }
    auto forged = twilight;
    forged.data[forged.pull_endpoint()]["base"]["repo"]["full_name"] = historical_repository;
    rejects([&] { forged.check("twilight-pr"); }, "Pull request");
    forged = twilight;
    forged.data[runs_endpoint(evidence_sha)]["workflow_runs"][0]["repository"]["full_name"] = historical_repository;
    rejects([&] { forged.check("twilight-pr"); }, "wrong-repository");
    rejects([&] { pr.check("twilight-pr"); }, "explicit repository");
    forged = twilight;
    forged.data["/pulls/18"] = forged.data[forged.pull_endpoint()];
    forged.data["/pulls/18"]["state"] = "closed";
    rejects([&] { forged.check("twilight-pr", 18); }, "Pull request");
}
} // namespace

int main() {
    return test_main([] {
        check_preflights();
        check_archives();
        check_github_artifacts();
        constexpr auto report_name = "beta09-security-envelope.json";
        auto report = safe_report(report_name);
        for (const auto& policy : transport_policies) {
            auto damaged = report;
            damaged["profiles"][policy.profile]["min_success_rps"] = 0.0;
            rejects([&] { verify_artifact_report(report_name, damaged); });
        }
        report["profiles"]["adcs"]["rss_growth_kib"] = 9999999;
        rejects([&] { verify_artifact_report(report_name, report); });
    });
}
