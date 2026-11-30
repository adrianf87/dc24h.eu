#include "ci_evidence_policy.hpp"
#include <iostream>

namespace {
using ci_evidence::Json;
constexpr int windows = 3, requests = 32;
bool ci_perf_near(double lhs, double rhs);

std::string required_source_sha(const std::string& sha) {
    ci_tool::require(ci_tool::valid_sha(sha, true), "Exact nonzero source commit SHA required");
    return sha;
}
Json compare(const std::string& image, const Json& runs, const Json& reference) {
    using namespace ci_evidence;
    ci_tool::require(reference.is_object() && get(reference, "schema") == 1 &&
        get(reference, "source_sha") == "96c3f873c2c94ea5e252b7db7e9b007b470330c2" &&
        get(reference, "workflow_run") == 45283779224LL &&
        get(reference, "workload") ==
            Json{{"requests", 12}, {"rate", 4}, {"concurrency", 2}},
        "Unexpected Stage I baseline provenance");
    ci_tool::require(get(get(reference, "profiles"), image.c_str()).is_object() &&
                     exact_keys(runs, {"adc", "adcs"}),
                     "Missing hosted Ubuntu image or ADC/ADCS profile");
    Json evidence = Json::object();
    bool all_passed = true;
    for (const char* name : {"adc", "adcs"}) {
        const auto entries = runs.at(name);
        ci_tool::require(entries.is_array() && entries.size() == windows,
                         "Incomplete endurance windows");
        const auto original = get(get(get(reference, "profiles"), image.c_str()), name);
        for (const char* field : {"p99_ms", "rps", "rss_after_kib", "error_rate"})
            ci_tool::require(numeric(get(original, field)), "Incomplete Stage I reference");
        ci_tool::require(numeric(get(original, "rps"), std::numeric_limits<double>::min()) &&
            numeric(get(original, "rss_after_kib"), std::numeric_limits<double>::min()) &&
            get(original, "error_rate") == 0, "Invalid successful Stage I reference");
        double max_p99 = 0, min_rps = std::numeric_limits<double>::infinity();
        double peak_rss = 0, minimum_before = std::numeric_limits<double>::infinity();
        for (const auto& row : entries) {
            ci_tool::require(row.is_object() && get(row, "schema") == 1 &&
                get(row, "profile") == name && get(row, "target") == "127.0.0.1 only" &&
                boolean(row, "capacity_claim", false) && get(row, "requests") == requests &&
                integer(get(row, "requests")) && get(row, "success") == requests &&
                integer(get(row, "success")) && get(row, "failure") == 0 &&
                integer(get(row, "failure")) && numeric(get(row, "error_rate")) &&
                get(row, "error_rate") == 0 && get(row, "concurrency") == 4 &&
                get(row, "configured_rate_per_second") == 8,
                "Unsafe failed or incomplete endurance workload");
            for (const char* field : {"p50_ms", "p95_ms", "p99_ms", "max_ms",
                "elapsed_seconds", "successful_requests_per_second", "target_rss_before_kib",
                "target_rss_after_kib", "target_cpu_mean_percent_one_core"})
                ci_tool::require(numeric(get(row, field)), "Missing finite endurance measurement");
            const double elapsed = get(row, "elapsed_seconds").get<double>();
            const double speed = get(row, "successful_requests_per_second").get<double>();
            ci_tool::require(get(row, "p50_ms") <= get(row, "p95_ms") &&
                get(row, "p95_ms") <= get(row, "p99_ms") &&
                get(row, "p99_ms") <= get(row, "max_ms") &&
                elapsed > 0 && speed > 0 &&
                get(row, "target_rss_before_kib") > 0 &&
                get(row, "target_rss_after_kib") > 0 &&
                ci_perf_near(speed, requests / elapsed),
                "Inconsistent endurance measurement");
            max_p99 = std::max(max_p99, get(row, "p99_ms").get<double>());
            min_rps = std::min(min_rps, speed);
            peak_rss = std::max(peak_rss, get(row, "target_rss_after_kib").get<double>());
            minimum_before = std::min(minimum_before,
                get(row, "target_rss_before_kib").get<double>());
        }
        const double limit = std::max(name == std::string("adc") ? 200.0 : 500.0,
                                      get(original, "p99_ms").get<double>() * 10);
        const double floor_rps = get(original, "rps").get<double>() * 0.4;
        const double growth = std::max(0.0, peak_rss - minimum_before);
        const bool passed = max_p99 <= limit && min_rps >= floor_rps && growth <= 32768;
        all_passed &= passed;
        evidence[name] = {{"windows", windows}, {"total_requests", windows * requests},
            {"concurrency", 4}, {"configured_rate_per_second", 8},
            {"baseline_p99_ms", original.at("p99_ms")}, {"observed_max_p99_ms", max_p99},
            {"baseline_rps", original.at("rps")}, {"observed_min_rps", min_rps},
            {"baseline_rss_after_kib", original.at("rss_after_kib")},
            {"observed_peak_rss_kib", peak_rss}, {"observed_rss_growth_kib", growth},
            {"errors", 0}, {"max_ci_p99_ms", limit},
            {"min_ci_rps", std::round(floor_rps * 1000) / 1000},
            {"max_ci_rss_growth_kib", 32768}, {"ci_regression_gate_passed", passed}};
    }
    return {{"schema", 1}, {"evidence", "hosted-ubuntu-loopback-endurance"},
        {"os", image}, {"baseline_sha", reference.at("source_sha")},
        {"baseline_run", reference.at("workflow_run")},
        {"baseline_workload", reference.at("workload")}, {"profiles", evidence},
        {"ci_regression_gate_passed", all_passed}, {"production_capacity_claim", false},
        {"note", "Different workload durations: Stage I 12 requests; Stage IV three 32-request windows. All 216 ADC/ADCS connections including Stage I-style smokes remain below the default per-IP 256 admissions/minute; API/WebAdmin lack comparable Stage I request-level measurements."}};
}
bool ci_perf_near(double lhs, double rhs) {
    return std::abs(lhs - rhs) <= std::max(0.01 * std::max(std::abs(lhs), std::abs(rhs)), 0.005);
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--os-image", "--runs", "--reference", "--sha", "--output"});
        required_source_sha(args.at("--sha"));
        ci_tool::write_exclusive(args.at("--output"), compare(args.at("--os-image"),
            ci_evidence::read_json(args.at("--runs"), 1024 * 1024),
            ci_evidence::read_json(args.at("--reference"), 1024 * 1024)));
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Stage IV endurance regression refused: " << error.what() << '\n';
        return 1;
    }
}
