#include "stage4_performance.hpp"

using namespace beta_test;

namespace {
Json windows() {
    Json result = Json::object();
    for (const auto* profile : {"adc", "adcs"}) {
        const Json report{{"schema", 1}, {"profile", profile}, {"target", "127.0.0.1 only"}, {"capacity_claim", false},
            {"requests", 32}, {"success", 32}, {"failure", 0}, {"error_rate", 0},
            {"p50_ms", 1}, {"p95_ms", 2}, {"p99_ms", 3}, {"max_ms", 3},
            {"elapsed_seconds", 4.267}, {"successful_requests_per_second", 7.5}, {"concurrency", 4},
            {"configured_rate_per_second", 8}, {"target_rss_before_kib", 10000}, {"target_rss_after_kib", 10100},
            {"target_cpu_mean_percent_one_core", 17.5}};
        result[profile] = Json::array({report, report, report});
    }
    return result;
}
}

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Pass the checked-in Stage I baseline");
        const auto baseline = Json::parse(read_file(argv[1]));
        require(baseline.at("workflow_run") == 45283779224LL && baseline.at("profiles").size() == 3);
        for (const auto* image : {"ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"}) {
            const auto result = compare_stage4_endurance(image, windows(), baseline);
            require(result.at("ci_regression_gate_passed") == true && result.at("production_capacity_claim") == false &&
                    result.at("baseline_sha") == baseline.at("source_sha"));
        }
        auto runs = windows();
        runs["adc"][0]["failure"] = 1;
        rejects([&] { (void)compare_stage4_endurance("ubuntu-22.04", runs, baseline); }, "failed or incomplete");
        runs = windows();
        runs["adcs"][1]["target_rss_after_kib"] = 90000;
        require(compare_stage4_endurance("ubuntu-24.04", runs, baseline).at("ci_regression_gate_passed") == false);
        runs = windows();
        runs["adc"][1].update(Json{{"p99_ms", 5000}, {"max_ms", 5000}});
        require(compare_stage4_endurance("ubuntu-26.04", runs, baseline).at("ci_regression_gate_passed") == false);
        runs = windows();
        runs["adcs"].erase(2);
        rejects([&] { (void)compare_stage4_endurance("ubuntu-22.04", runs, baseline); }, "Incomplete endurance");
        for (const auto& mutation : {Json{{"successful_requests_per_second", 0}},
                Json{{"successful_requests_per_second", 1000}}, Json{{"elapsed_seconds", 0}},
                Json{{"target_cpu_mean_percent_one_core", nullptr}}, Json{{"target_rss_before_kib", 0}},
                Json{{"schema", true}}, Json{{"max_ms", 1}}}) {
            runs = windows();
            runs["adc"][0].update(mutation);
            rejects([&] { (void)compare_stage4_endurance("ubuntu-22.04", runs, baseline); });
        }
        runs = windows();
        runs["adc"][1].update(Json{{"target_rss_before_kib", 8000}, {"target_rss_after_kib", 42000}});
        require(compare_stage4_endurance("ubuntu-24.04", runs, baseline).at("ci_regression_gate_passed") == false);
        auto altered = baseline;
        altered["workflow_run"] = 45283779225LL;
        rejects([&] { (void)compare_stage4_endurance("ubuntu-24.04", windows(), altered); }, "provenance");
        altered = baseline;
        altered["profiles"]["ubuntu-24.04"]["adc"]["rps"] = std::numeric_limits<double>::quiet_NaN();
        rejects([&] { (void)compare_stage4_endurance("ubuntu-24.04", windows(), altered); });
        for (const auto& invalid : {std::string{}, std::string(40, '0'), std::string(39, 'a'), std::string(40, 'A'),
                                    std::string("unknown")}) {
            rejects([&] { (void)required_source_sha(invalid); }, "source commit SHA");
        }
        require(required_source_sha(std::string(40, 'a')) == std::string(40, 'a'));
    });
}
