#include "beta_evidence.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        const std::string sha(40, 'a');
        constexpr auto image = "ubuntu-24.04";
        const Json provenance{{"schema", 1}, {"source_sha", sha}, {"os_image", image}};
        for (const std::string_view mutation : {"", "missing", "sha", "os", "fake_success", "rss",
                                               "no_browser", "no_fault", "skipped", "failed", "duplicate"}) {
            const TestDirectory root("dc24h-integrated-chaos");
            std::array<Json, evidence_files.size()> rows;
            rows.fill(provenance);
            auto& [auth, restore, rollback, endurance, probes, gate] = rows;
            auth.update(Json{{"evidence", "real-account-admin-node-apache-authenticated-totp"},
                {"maintenance_mode", true}, {"hub_readonly_boundary_verified", true}, {"requests", 24},
                {"success", 24}, {"failure", 0}, {"request_spacing_ms", 1100}, {"batch_spacing_ms", 2200},
                {"capacity_claim", false}, {"synthetic_credentials_only", true}, {"p99_ms", 45},
                {"max_ci_p99_ms", 2500}, {"successful_requests_per_second", 17.6},
                {"cpu_mean_percent_one_core", 45}, {"rss_after_kib", {{"account_admin", 1234},
                    {"gateway", 4567}, {"apache", 2222}}}});
            for (const auto* key : {"fresh_password_totp_login_accepted", "old_browser_cookie_refused",
                                    "revoked_passkey_login_options_refused", "real_browser_webauthn_exercised",
                                    "restored_browser_password_passkey_accepted", "restored_browser_summary_accepted",
                                    "restored_browser_assertion_replay_refused",
                                    "restored_browser_revoke_invalidated_session",
                                    "revoked_passkey_persisted_after_restart"}) {
                restore[key] = true;
            }
            restore["production_recovery_claim"] = false;
            rollback.update(Json{{"historical_binary_distinct", true},
                {"previous_binary_database_status_accepted", true},
                {"fresh_mariadb_v11_and_five_private_files_restored", true},
                {"previous_version", "beta-0.5.16"}, {"current_version", "beta-0.9.20"},
                {"production_rollback_claim", false}});
            endurance.update(Json{{"os", image}, {"ci_regression_gate_passed", true},
                                   {"production_capacity_claim", false}});
            probes["evidence"] = "isolated-ubuntu-vm-only";
            for (const auto* profile : {"adc", "adcs"}) {
                probes["profiles"][profile] = {{"profile", profile}, {"requests", 12}, {"success", 12},
                                                {"failure", 0}, {"capacity_claim", false}};
            }
            gate["ci_regression_gate_passed"] = true;
            if (mutation == "sha") {
                auth["source_sha"] = std::string(40, 'b');
            } else if (mutation == "os") {
                auth["os_image"] = "debian-13";
            } else if (mutation == "fake_success") {
                auth["success"] = true;
            } else if (mutation == "rss") {
                auth["rss_after_kib"] = Json::object();
            } else if (mutation == "no_browser") {
                restore["restored_browser_password_passkey_accepted"] = false;
            }
            for (std::size_t i = 0; i < rows.size(); ++i) {
                if (i != 1 || mutation != "missing") {
                    save(root.path / evidence_files[i], rows[i]);
                }
            }
            std::string xml = "<testsuite>";
            for (const std::string name : fault_cases) {
                if (mutation != "no_fault") {
                    xml += "<testcase name=\"" + name + "\">";
                    if (name == fault_cases.front() && (mutation == "skipped" || mutation == "failed")) {
                        xml += mutation == "skipped" ? "<skipped/>" : "<failure/>";
                    }
                    xml += "</testcase>";
                }
            }
            if (mutation == "duplicate") {
                xml += "<testcase name=\"" + std::string(fault_cases.front()) + "\"/>";
            }
            const auto junit = root.path / "faults.xml";
            write_private_file(junit, xml + "</testsuite>");
            if (mutation.empty()) {
                const auto report = integrated_chaos(root.path, junit, sha, image);
                require(report.at("ci_regression_gate_passed") == true && report.at("production_claim") == false);
            } else {
                rejects([&] { integrated_chaos(root.path, junit, sha, image); });
            }
        }
    });
}
