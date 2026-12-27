#include "beta_qualification_fixtures.hpp"
#include "beta_evidence.hpp"

#include <limits>

using namespace beta_test;

namespace {
void make_reports(const fs::path& checkout, const fs::path& reports) {
    constexpr std::array metadata{
        std::pair{"CMakeLists.txt", "set(DC24H_VERSION \"beta-0.7.20\")"},
        std::pair{"webadmin/src/lib/status.ts", "WEBADMIN_VERSION = \"beta-0.7.20\""},
        std::pair{"README.md", "Current development version: beta-0.7.20"},
        std::pair{"CHANGELOG.md", "beta-0.7.20"},
        std::pair{"doc/us/BETA_0.7_STAGE_V.md", "NO-GO"},
        std::pair{"doc/pl/BETA_0.7_STAGE_V.md", "NO-GO"},
    };
    for (const auto& [name, content] : metadata) {
        const auto path = checkout / name;
        fs::create_directories(path.parent_path());
        write_private_file(path, content);
    }
    const Json package{{"name", "dc24h-webadmin"}, {"version", "0.7.20"}};
    save(checkout / "webadmin/package.json", package);
    auto lock = package;
    lock["packages"][""] = package;
    const auto lockfile = checkout / "webadmin/package-lock.json";
    save(lockfile, lock);
    Json profiles = Json::object(), times = Json::object();
    for (const auto& policy : transport_policies) {
        profiles[policy.profile] = {{"windows", 3}, {"samples", 3 * policy.requests}, {"failed_requests", 0},
            {"ci_regression_envelope_passed", true}, {"max_observed_p99_ms", 20}, {"min_success_rps", policy.min_rps},
            {"max_cpu_percent_one_core", 20}, {"rss_growth_kib", 1024}};
    }
    for (const auto* name : bounded_cases) {
        times[name] = 2;
    }
    const std::map<std::string, Json> fixtures{
        {"beta07-supply-chain.json", {{"npm_lock_sha256", file_sha256(lockfile)},
            {"npm_transitive_locked_packages", 1}, {"npm_registry_integrity_entries", 1},
            {"pinned_actions", {"actions/checkout@" + other_sha}},
            {"sbom_components", Json::array({{{"package", "public-pkg"}, {"version", "1.2.3"},
                                             {"integrity_sha256", std::string(64, 'c')}}})}}},
        {"beta07-npm-audit.json", {{"production_dependencies_audited", true}, {"advisory_totals", {{"high", 0}, {"critical", 0}}},
            {"unreviewed_high_or_critical", 0}, {"raw_advisories_exported", false}}},
        {"beta07-transport-performance.json", {{"profiles", profiles}, {"within_profile_windows_comparable", true},
            {"production_capacity_or_sla_claim", false}}},
        {"beta07-bounded-faults.json", {{"required_cases", bounded_cases}, {"case_seconds", times},
            {"case_terminal_bound_seconds", 240}, {"read_only_aggregate_evidence", true},
            {"all_required_fault_cases_passed", true}, {"production_sla_claim", false}}},
        {"beta07-dpkg-rollback.json", {{"actual_dpkg_installed_upgrade_downgrade", true},
            {"fresh_sql_and_five_store_preflight_succeeded", true}, {"production_package_or_rollback_claim", false}}},
        {"stage1-matched-recovery.json", {{"mariadb_schema", 11}, {"paired_private_files", 5},
            {"matched_restore_completed", true}, {"fresh_rollback_completed", true},
            {"fresh_destination_preflight_before_each_restore", true}, {"production_sla_claim", false}}},
        {"beta06-integrated-chaos.json", {{"ci_regression_gate_passed", true}, {"production_claim", false}}},
    };
    for (const auto* image : ubuntu_images) {
        const auto directory = reports / image;
        fs::create_directories(directory);
        for (auto [name, report] : fixtures) {
            report.update(Json{{"schema", 1}, {"source_sha", fixture_sha}, {"os_image", image}});
            save(directory / name, report);
        }
    }
}
} // namespace

int main() {
    return test_main([] {
        const TestDirectory directory("dc24h-release-candidate");
        const auto checkout = directory.path / "checkout";
        const auto reports = directory.path / "reports";
        make_reports(checkout, reports);
        auto manifest = complete_stage1_manifest();
        const auto evaluate = [&] { return release_candidate(manifest, fixture_sha, reports, checkout); };
        const auto result = evaluate();
        require(result.at("mandatory_redacted_reports_checked") == 21 &&
                result.at("github_run_authenticity_independently_verified") == false &&
                result.at("merge_authorized") == false && result.at("production_deployment_authorized") == false,
                "Synthetic RC evidence must never approve merge or deployment");

        const auto image = reports / ubuntu_images.front();
        const auto audit_file = image / "beta07-npm-audit.json";
        const auto original_audit = read_file(audit_file);
        auto audit = Json::parse(original_audit);
        audit["source_sha"] = other_sha;
        write_private_file(audit_file, audit.dump());
        rejects(evaluate);
        audit["source_sha"] = fixture_sha;
        audit["unreviewed_high_or_critical"] = 1;
        write_private_file(audit_file, audit.dump());
        rejects(evaluate);
        fs::remove(audit_file);
        rejects(evaluate);
        write_private_file(audit_file, original_audit);

        const auto recovery_file = image / "stage1-matched-recovery.json";
        const auto original_recovery = read_file(recovery_file);
        auto recovery = Json::parse(original_recovery);
        recovery["os_image"] = ubuntu_images.back();
        write_private_file(recovery_file, recovery.dump());
        rejects(evaluate, "Wrong-head or malformed");
        recovery.erase("os_image");
        write_private_file(recovery_file, recovery.dump());
        rejects(evaluate, "Wrong-head or malformed");
        recovery["ubuntu"] = "Ubuntu 24.04.3 LTS";
        write_private_file(recovery_file, recovery.dump());
        rejects(evaluate, "Wrong-head or malformed");
        recovery["ubuntu"] = "Ubuntu 22.04.5 LTS";
        write_private_file(recovery_file, recovery.dump());
        require(evaluate().at("mandatory_redacted_reports_checked") == 21,
                "A historical recovery report for the matching Ubuntu image was refused");
        write_private_file(recovery_file, original_recovery);

        manifest["jobs"][0]["status"] = "in_progress";
        rejects(evaluate);
        manifest = complete_stage1_manifest();

        using Mutation = void (*)(Json&);
        using Case = std::pair<const char*, Mutation>;
        for (const auto& [name, corrupt] : {
                 Case{"beta07-transport-performance.json", [](Json& d) { d["profiles"]["adc"]["samples"] = 1; }},
                 Case{"beta07-transport-performance.json", [](Json& d) { d["profiles"]["adcs"]["ci_regression_envelope_passed"] = false; }},
                 Case{"beta07-transport-performance.json", [](Json& d) {
                     d["profiles"]["authenticated_https"]["min_success_rps"] = std::numeric_limits<double>::quiet_NaN();
                 }},
                 Case{"beta07-bounded-faults.json", [](Json& d) { d["case_seconds"] = {{"adc.login.process", 0}}; }},
                 Case{"beta07-bounded-faults.json", [](Json& d) { d["case_seconds"]["adc.login.process"] = 241; }},
                 Case{"beta07-supply-chain.json", [](Json& d) { d["npm_lock_sha256"] = std::string(64, 'b'); }},
                 Case{"beta07-supply-chain.json", [](Json& d) { d["sbom_components"][0]["integrity_sha256"] = "bad"; }},
                 Case{"stage1-matched-recovery.json", [](Json& d) { d["mariadb_schema"] = 14; }},
                 Case{"stage1-matched-recovery.json", [](Json& d) { d["paired_private_files"] = 4; }},
                 Case{"stage1-matched-recovery.json", [](Json& d) { d.erase("fresh_destination_preflight_before_each_restore"); }}}) {
            const auto path = image / name;
            const auto original = read_file(path);
            auto report = Json::parse(original);
            corrupt(report);
            write_private_file(path, report.dump());
            rejects(evaluate);
            write_private_file(path, original);
        }
        write_private_file(checkout / "webadmin/package.json", R"({"name":"dc24h-webadmin","version":"0.6.20"})");
        rejects(evaluate, "Unaligned npm");
    });
}
