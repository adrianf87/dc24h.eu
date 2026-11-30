#pragma once

#include "ci_evidence_policy.hpp"

namespace ci_perf {
using ci_evidence::Json;
struct Budget {
    int requests;
    int concurrency;
    double p99_ceiling_ms;
    double min_rps;
    double max_cpu_percent_one_core;
    int max_rss_growth_kib;
};
inline const std::map<std::string, Budget> policy{
    {"adc", {32, 4, 500.0, 2.0, 400.0, 65536}},
    {"adcs", {32, 4, 1000.0, 2.0, 400.0, 65536}},
    {"authenticated_https", {8, 2, 2000.0, 0.2, 400.0, 131072}},
};
constexpr int windows = 3;

inline Json policy_json() {
    Json result = Json::object();
    for (const auto& [name, p] : policy)
        result[name] = {{"requests", p.requests}, {"concurrency", p.concurrency},
            {"p99_ceiling_ms", p.p99_ceiling_ms}, {"min_rps", p.min_rps},
            {"max_cpu_percent_one_core", p.max_cpu_percent_one_core},
            {"max_rss_growth_kib", p.max_rss_growth_kib}};
    return result;
}
inline bool near(double lhs, double rhs, double relative, double absolute) {
    return std::isfinite(lhs) && std::isfinite(rhs) &&
        std::abs(lhs - rhs) <= std::max(relative * std::max(std::abs(lhs), std::abs(rhs)), absolute);
}
inline void validate_profile_summary(const std::string& profile, const Json& value) {
    using namespace ci_evidence;
    const auto it = policy.find(profile);
    ci_tool::require(it != policy.end() && value.is_object(),
                     "Unknown or missing performance profile");
    const auto& p = it->second;
    ci_tool::require(get(value, "windows") == windows &&
        integer(get(value, "windows")) && integer(get(value, "samples")) &&
        get(value, "samples") == windows * p.requests &&
        integer(get(value, "failed_requests")) && get(value, "failed_requests") == 0 &&
        boolean(value, "ci_regression_envelope_passed", true),
        "Missing successful performance samples");
    for (const auto& [key, limit] : {std::pair{"max_observed_p99_ms", p.p99_ceiling_ms},
                                     {"max_cpu_percent_one_core", p.max_cpu_percent_one_core},
                                     {"rss_growth_kib", p.max_rss_growth_kib}})
        ci_tool::require(numeric(get(value, key), 0, limit),
                         "Nonfinite or exceeded performance/resource budget");
    ci_tool::require(numeric(get(value, "min_success_rps"), p.min_rps),
                     "Unacceptable or nonfinite successful throughput");
}
inline Json evaluate(const std::string& sha, const std::string& image,
                     const Json& adc, const Json& https) {
    using namespace ci_evidence;
    ci_tool::require(ci_tool::valid_sha(sha) && ci_tool::ubuntu_image(image) &&
        get(adc, "schema") == 1 && get(adc, "source_sha") == sha &&
        get(adc, "os_image") == image && get(https, "schema") == 1 &&
        get(https, "source_sha") == sha && get(https, "os_image") == image,
        "Wrong-head or wrong-image performance evidence");
    const auto adc_runs = get(adc, "windows");
    const auto https_runs = get(https, "beta07_three_windows");
    ci_tool::require(adc_runs.is_object() && adc_runs.size() == 2 &&
        adc_runs.contains("adc") && adc_runs.contains("adcs") && https_runs.is_array(),
        "Incomplete transport profile matrix");
    Json profiles = adc_runs;
    profiles["authenticated_https"] = https_runs;
    Json approved = Json::object();
    for (const auto& [profile, p] : policy) {
        const auto& runs = profiles.at(profile);
        ci_tool::require(runs.is_array() && runs.size() == windows,
                         "Exactly three measurement windows are required");
        std::vector<double> p99s, rps, cpus, rss_start, rss_end;
        for (int i = 0; i < windows; ++i) {
            const auto& row = runs.at(i);
            ci_tool::require(row.is_object() && get(row, "schema") == 1 &&
                integer(get(row, "requests")) && get(row, "requests") == p.requests &&
                integer(get(row, "success")) && get(row, "success") == p.requests &&
                integer(get(row, "failure")) && get(row, "failure") == 0 &&
                get(row, "concurrency") == p.concurrency,
                "Incomparable or failed measurement window");
            // The optional production_sla_claim may be absent or explicitly false.
            ci_tool::require(!row.contains("production_sla_claim") ||
                boolean(row, "production_sla_claim", false),
                "Invalid production SLA claim");
            if (profile == "authenticated_https")
                ci_tool::require(get(row, "window") == i + 1 &&
                    get(row, "rate_limit_safe_batch_spacing_ms") == 2200,
                    "Incomparable HTTPS measurement window");
            else ci_tool::require(get(row, "profile") == profile &&
                get(row, "configured_rate_per_second") == 8 &&
                boolean(row, "capacity_claim", false),
                "Incomparable native measurement window");
            for (const char* field : {"p50_ms", "p95_ms", "p99_ms", "elapsed_seconds",
                                      "successful_requests_per_second"})
                ci_tool::require(numeric(get(row, field)), "Invalid numeric latency/throughput");
            const auto samples = get(row, "latency_samples_ms");
            ci_tool::require(samples.is_array() && samples.size() == static_cast<std::size_t>(p.requests),
                             "Missing measured latency samples");
            std::vector<double> sorted;
            for (const auto& sample : samples) {
                ci_tool::require(numeric(sample), "Invalid measured latency");
                sorted.push_back(sample.get<double>());
            }
            ci_tool::require(std::is_sorted(sorted.begin(), sorted.end()),
                             "Measured latencies are not sorted");
            for (const auto& [name, fraction] : {std::pair{"p50_ms", 0.50},
                                                  {"p95_ms", 0.95}, {"p99_ms", 0.99}}) {
                const auto rank = static_cast<std::size_t>(std::ceil(p.requests * fraction)) - 1;
                const double percentile = std::nearbyint(sorted[rank] * 1000) / 1000;
                ci_tool::require(near(get(row, name).get<double>(), percentile, 0, 0.005),
                                 "Percentiles not backed by measured latencies");
            }
            const double elapsed = get(row, "elapsed_seconds").get<double>();
            const double speed = get(row, "successful_requests_per_second").get<double>();
            ci_tool::require(elapsed > 0 && speed > 0 &&
                get(row, "p50_ms") <= get(row, "p95_ms") &&
                get(row, "p95_ms") <= get(row, "p99_ms") &&
                elapsed * 1000 >= sorted.back() && near(speed, p.requests / elapsed, 0.02, 0.005),
                "Inconsistent percentile or successful RPS");
            double cpu = 0, before = 0, after = 0;
            if (profile == "authenticated_https") {
                const auto rss_before = get(row, "rss_before_kib");
                const auto rss_after = get(row, "rss_after_kib");
                const auto cpu_process = get(row, "cpu_mean_percent_one_core_by_process");
                ci_tool::require(rss_before.is_object() && rss_after.is_object() &&
                    cpu_process.is_object() && rss_before.size() == 3 &&
                    rss_after.size() == 3 && cpu_process.size() == 3,
                    "Missing real C++/Node/Apache RSS observation");
                for (const char* component : {"account_admin", "gateway", "apache"}) {
                    const auto b = get(rss_before, component), a = get(rss_after, component),
                               c = get(cpu_process, component);
                    ci_tool::require(numeric(b, 0.000001) && numeric(a, 0.000001) && numeric(c),
                                     "Invalid C++/Node/Apache memory or CPU reading");
                    before += b.get<double>(); after += a.get<double>(); cpu += c.get<double>();
                }
                ci_tool::require(numeric(get(row, "cpu_mean_percent_one_core")) &&
                    near(cpu, get(row, "cpu_mean_percent_one_core").get<double>(), 0, 0.005),
                    "Contradictory C++/Node/Apache CPU measurements");
            } else {
                const auto b = get(row, "target_rss_before_kib"),
                           a = get(row, "target_rss_after_kib"),
                           c = get(row, "target_cpu_mean_percent_one_core");
                ci_tool::require(numeric(b, 0.000001) && numeric(a, 0.000001) && numeric(c) &&
                    get(row, "target") == "127.0.0.1 only" &&
                    (!row.contains("error_kinds") || get(row, "error_kinds") == Json::object()),
                    "Unsafe or incomplete native transport observation");
                before = b.get<double>(); after = a.get<double>(); cpu = c.get<double>();
            }
            p99s.push_back(get(row, "p99_ms").get<double>());
            rps.push_back(speed); cpus.push_back(cpu);
            rss_start.push_back(before); rss_end.push_back(after);
        }
        const double growth = std::max(0.0, *std::max_element(rss_end.begin(), rss_end.end()) -
                                            *std::min_element(rss_start.begin(), rss_start.end()));
        const auto max_p99 = *std::max_element(p99s.begin(), p99s.end());
        const auto min_rps = *std::min_element(rps.begin(), rps.end());
        const auto max_cpu = *std::max_element(cpus.begin(), cpus.end());
        ci_tool::require(max_p99 <= p.p99_ceiling_ms && min_rps >= p.min_rps &&
                         max_cpu <= p.max_cpu_percent_one_core &&
                         growth <= p.max_rss_growth_kib,
                         "Predeclared hosted CI regression envelope exceeded");
        approved[profile] = {{"windows", windows}, {"samples", windows * p.requests},
            {"max_observed_p99_ms", max_p99}, {"min_success_rps", min_rps},
            {"max_cpu_percent_one_core", max_cpu}, {"rss_growth_kib", growth},
            {"failed_requests", 0}, {"ci_regression_envelope_passed", true}};
    }
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
            {"profiles", approved}, {"within_profile_windows_comparable", true},
            {"across_protocol_rps_directly_comparable", false},
            {"production_capacity_or_sla_claim", false}};
}
} // namespace ci_perf
