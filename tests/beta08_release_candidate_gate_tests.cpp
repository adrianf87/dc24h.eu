#include "beta08_stage_evidence.hpp"
#include "beta_qualification.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        const TestDirectory fixture("beta08-candidate");
        const auto checkout = fixture.path / "checkout";
        const auto reports = fixture.path / "reports";
        const auto hardening = fixture.path / "hardening";
        const std::string sha(40, 'a');
        const std::map<fs::path, std::string> files{
            {"CMakeLists.txt", "project(dc24h VERSION 0.8.20)\nset(DC24H_VERSION \"beta-0.8.20\")"},
            {"webadmin/src/lib/status.ts", "WEBADMIN_VERSION = \"beta-0.8.20\""},
            {"webadmin/tests/remote-incident-journal.test.ts", "version: \"beta-0.8.20\""},
            {"README.md", "Current development version: beta-0.8.20"},
            {"doc/README.md", "Current development version: beta-0.8.20"},
            {"CHANGELOG.md", "beta-0.8.17–beta-0.8.20"},
            {"doc/us/BETA_0.8_STAGE_V.md", "NO-GO"},
            {"doc/pl/BETA_0.8_STAGE_V.md", "NO-GO"}
        };
        for (const auto& [path, content] : files) {
            fs::create_directories((checkout / path).parent_path());
            write_private_file(checkout / path, content);
        }
        const Json package{{"name", "dc24h-webadmin"}, {"version", "0.8.20"}};
        save(checkout / "webadmin/package.json", package);
        auto lock = package;
        lock["packages"][""] = package;
        save(checkout / "webadmin/package-lock.json", lock);
        const auto digest = file_sha256(checkout / "webadmin/package-lock.json");
        Json profiles = Json::object();
        for (const auto& policy : transport_policies) {
            profiles[policy.profile] = {{"windows", 3}, {"samples", 3 * policy.requests}, {"failed_requests", 0},
                                       {"ci_regression_envelope_passed", true}, {"max_observed_p99_ms", 10}};
        }
        const std::map<std::string, Json> contents{
            {"beta07-supply-chain.json", {{"npm_lock_sha256", digest}, {"pinned_actions", {"pinned"}}}},
            {"beta07-transport-performance.json", {{"profiles", profiles}}},
            {"beta08-transport-evidence.json", {{"profiles", profiles}, {"npm_lock_sha256", digest},
                {"all_three_profiles_recomputed", true}, {"cross_protocol_throughput_equivalent", false},
                {"production_sla_or_capacity_claim", false}}},
            {"beta08-build-chain-audit.json", {{"npm_lock_sha256", digest}, {"runtime_and_build_chain_audited", true},
                {"scope_enforced_by_invoking_npm", true}, {"unreviewed_high_or_critical", 0},
                {"dependency_exceptions", Json::array()}, {"raw_advisories_exported", false}}},
            {"beta07-bounded-faults.json", {{"all_required_fault_cases_passed", true}, {"production_sla_claim", false}}},
            {"beta07-dpkg-rollback.json", {{"actual_dpkg_installed_upgrade_downgrade", true}}},
            {"stage1-matched-recovery.json", {{"mariadb_schema", 11}, {"paired_private_files", 5},
                {"matched_restore_completed", true}, {"fresh_rollback_completed", true},
                {"fresh_destination_preflight_before_each_restore", true}, {"production_sla_claim", false}}},
            {"beta06-integrated-chaos.json", {{"ci_regression_gate_passed", true}}}
        };
        const auto identity = [&](std::string_view image) -> Json {
            return {{"schema", 1}, {"source_sha", sha}, {"os_image", image}};
        };
        for (const auto* image : ubuntu_images) {
            fs::create_directories(reports / image);
            for (const auto& [name, content] : contents) {
                auto document = identity(image);
                document.update(content);
                save(reports / image / name, document);
            }
        }
        const auto hardening_image = hardening / "ubuntu-24.04";
        fs::create_directories(hardening_image);
        auto tsan = identity("ubuntu-24.04"), fuzz = tsan;
        tsan.update(Json{{"result", "passed"}, {"suite", "beta08-tsan"}, {"tests", 3}});
        fuzz.update(Json{{"all_required_fuzz_checks_passed", true}, {"observed_runs", 1024},
                         {"sanitizer_findings", 0}, {"raw_traces_uploaded", false}});
        save(hardening_image / "tsan-provenance.json", tsan);
        save(hardening_image / "fuzz-smoke.json", fuzz);

        const auto check = [&] { return beta08_candidate(checkout, sha, reports, hardening); };
        const auto result = check();
        require(result["authenticated_github_api_verification_still_required"] == true &&
                result["merge_authorized"] == false && result["locally_consistent_redacted_reports"] == 26);
        rejects([&] { beta08_candidate(checkout, std::string(40, 'b'), reports, hardening); }, "Wrong-head");
        const auto recovery_path = reports / "ubuntu-24.04/stage1-matched-recovery.json";
        const auto original_recovery = read_file(recovery_path);
        write_private_file(recovery_path, read_file(reports / "ubuntu-22.04/stage1-matched-recovery.json"));
        rejects(check, "wrong-image");
        auto recovery = Json::parse(original_recovery);
        recovery["fresh_rollback_completed"] = false;
        write_private_file(recovery_path, recovery.dump());
        rejects(check, "five-store recovery");
        write_private_file(recovery_path, original_recovery);
        const auto active = checkout / "webadmin/tests/remote-incident-journal.test.ts";
        write_private_file(active, "version: \"beta-0.7.20\"");
        rejects(check, "release-candidate metadata");
        write_private_file(active, files.at("webadmin/tests/remote-incident-journal.test.ts"));
        const auto audit_path = reports / "ubuntu-24.04/beta08-build-chain-audit.json";
        const auto original = Json::parse(read_file(audit_path));
        for (const auto* field : {"scope_enforced_by_invoking_npm", "runtime_and_build_chain_audited"}) {
            auto broken = original;
            broken[field] = false;
            write_private_file(audit_path, broken.dump());
            rejects(check, "runtime or build-chain");
        }
        fs::remove(audit_path);
        rejects(check, "candidate report");
        save(audit_path, original);
        fs::remove(hardening_image / "fuzz-smoke.json");
        rejects(check, "candidate report");
    });
}
