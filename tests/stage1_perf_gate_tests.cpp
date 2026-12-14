#include "stage4_performance.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        Json policy{{"schema", 1}, {"approved_before_utc", "2026-11-22T12:00:00Z"},
                    {"max_cpu_percent", 80}, {"max_rss_kib", 200000}, {"max_mariadb_threads", 50}, {"max_mariadb_errors", 0}};
        Json evidence{{"schema", 1}, {"measurement_started_utc", "2026-11-23T12:00:00Z"},
            {"target", {{"os", "Debian"}, {"release", "13"}, {"cpu", "Intel Xeon D-1521"}, {"logical_threads", 8},
                        {"memory_mib", 31997}, {"isolated", true}, {"systemd", true}, {"commit_sha", std::string(40, 'a')}}},
            {"resources", {{"cpu_peak_percent", 50}, {"rss_peak_kib", 100000}, {"mariadb_peak_threads", 8}, {"mariadb_errors", 0}}}};
        for (const auto* profile : performance_profiles) {
            policy["profiles"][profile] = {{"max_p95_ms", 100}, {"max_p99_ms", 200}, {"max_error_rate", 0}, {"min_success_rps", 1}};
            evidence["profiles"][profile] = {{"schema", 1}, {"profile", profile}, {"target", "127.0.0.1 only"},
                {"capacity_claim", false}, {"requests", 10}, {"success", 10}, {"failure", 0}, {"elapsed_seconds", 3},
                {"error_rate", 0}, {"successful_requests_per_second", 3.333}, {"p50_ms", 10}, {"p95_ms", 20}, {"p99_ms", 30}};
        }
        const auto result = evaluate_stage1_performance(policy, evidence);
        require(result.at("numerical_thresholds_met") == true && result.at("capacity_claim") == false &&
                result.at("release_approved") == false && result.at("requires_independent_operator_review") == true);
        auto changed = evidence;
        changed["profiles"]["api"]["p99_ms"] = 300;
        changed["resources"]["mariadb_errors"] = 2;
        const auto failed = evaluate_stage1_performance(policy, changed);
        require(failed.at("numerical_thresholds_met") == false &&
                failed.at("failed_checks") == Json::array({"api", "mariadb_errors"}));
        for (const auto* profile : {"api", "adcs"}) {
            changed = evidence;
            changed["profiles"].erase(profile);
            rejects([&] { (void)evaluate_stage1_performance(policy, changed); });
        }
        changed = evidence;
        changed["resources"].erase("cpu_peak_percent");
        rejects([&] { (void)evaluate_stage1_performance(policy, changed); });
        changed = evidence;
        changed["target"]["cpu"] = "AMD EPYC";
        rejects([&] { (void)evaluate_stage1_performance(policy, changed); });
        auto late = policy;
        late["approved_before_utc"] = evidence.at("measurement_started_utc");
        rejects([&] { (void)evaluate_stage1_performance(late, evidence); }, "must predate");
        late["approved_before_utc"] = "2026-02-30T12:00:00Z";
        rejects([&] { (void)evaluate_stage1_performance(late, evidence); }, "Invalid UTC");
        for (const auto& mutation : {Json{{"requests", 0}}, Json{{"successful_requests_per_second", 1000}},
                Json{{"elapsed_seconds", 0}}, Json{{"success", 0}, {"failure", 10}, {"error_rate", 1},
                {"successful_requests_per_second", 0}}, Json{{"success", -1}, {"failure", 11}, {"error_rate", 1.1}}}) {
            changed = evidence;
            changed["profiles"]["adc"].update(mutation);
            rejects([&] { (void)evaluate_stage1_performance(policy, changed); });
        }
    });
}
