#include "stage4_performance.hpp"

#include <algorithm>
#include <cmath>
#include <limits>
#include <regex>

namespace beta_test {
namespace {

double number(const Json& document, const char* key) {
    const auto& value = member(document, key);
    require(value.is_number() && value >= 0 && std::isfinite(value.get<double>()),
            std::string("Missing or invalid numerical metric: ") + key);
    return value.get<double>();
}

bool consistent_throughput(double observed, double expected) {
    return std::abs(observed - expected) <= std::max(0.005, 0.01 * std::max(observed, expected));
}

bool integer(const Json& document, const char* field, int expected) {
    const auto& value = member(document, field);
    return value.is_number_integer() && value == expected;
}

std::pair<std::chrono::sys_seconds, std::string> utc_time(const Json& value) {
    static const std::regex pattern(R"(([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,6}))?Z)");
    const auto timestamp = value.get<std::string>();
    std::smatch parts;
    require(std::regex_match(timestamp, parts, pattern), "A UTC timestamp ending in Z is required");
    const auto year = std::stoi(parts[1]);
    const auto month = std::stoi(parts[2]);
    const auto day = std::stoi(parts[3]);
    const auto hour = std::stoi(parts[4]);
    const auto minute = std::stoi(parts[5]);
    const auto second = std::stoi(parts[6]);
    const std::chrono::year_month_day date{std::chrono::year(year), std::chrono::month(static_cast<unsigned>(month)),
                                           std::chrono::day(static_cast<unsigned>(day))};
    require(year > 0 && date.ok() && hour < 24 && minute < 60 && second < 60, "Invalid UTC timestamp");
    const auto seconds = std::chrono::sys_days(date) + std::chrono::hours(hour) +
                         std::chrono::minutes(minute) + std::chrono::seconds(second);
    auto fraction = parts[7].str();
    fraction.resize(6, '0');
    return {seconds, fraction};
}

void check_probe_identity(const Json& report, std::string_view profile) {
    require(integer(report, "schema", 1) && member(report, "profile") == profile &&
            member(report, "target") == "127.0.0.1 only" && member(report, "capacity_claim") == false,
            "Unexpected isolated performance probe identity");
}

bool stage1_profile(const Json& report, const Json& limits, std::string_view profile) {
    check_probe_identity(report, profile);
    const auto requests = number(report, "requests");
    const auto successes = number(report, "success");
    const auto failures = number(report, "failure");
    const auto elapsed = number(report, "elapsed_seconds");
    const auto error_rate = number(report, "error_rate");
    const auto rps = number(report, "successful_requests_per_second");
    const auto p50 = number(report, "p50_ms");
    const auto p95 = number(report, "p95_ms");
    const auto p99 = number(report, "p99_ms");
    require(report.at("requests").is_number_integer() && requests >= 1 && requests <= 1000 &&
            report.at("success").is_number_integer() && successes >= 1 &&
            report.at("failure").is_number_integer() && successes + failures == requests &&
            elapsed > 0 && std::abs(error_rate - failures / requests) <= 0.000001 &&
            consistent_throughput(rps, successes / elapsed) && p50 <= p95 && p95 <= p99,
            "Inconsistent Stage I probe result");
    const auto max_p95 = number(limits, "max_p95_ms");
    const auto max_p99 = number(limits, "max_p99_ms");
    const auto max_error_rate = number(limits, "max_error_rate");
    const auto min_rps = number(limits, "min_success_rps");
    return p95 <= max_p95 && p99 <= max_p99 && error_rate <= max_error_rate && rps >= min_rps;
}

Json endurance_profile(std::string_view profile, const Json& windows, const Json& baseline) {
    require(windows.is_array() && windows.size() == endurance_windows, "Incomplete endurance windows");
    const auto baseline_p99 = number(baseline, "p99_ms");
    const auto baseline_rps = number(baseline, "rps");
    const auto baseline_rss = number(baseline, "rss_after_kib");
    require(baseline_rps > 0 && baseline_rss > 0 && number(baseline, "error_rate") == 0,
            "Invalid successful Stage I reference");

    double max_p99 = 0, min_rps = std::numeric_limits<double>::infinity();
    double peak_rss = 0, min_rss_before = std::numeric_limits<double>::infinity();
    for (const auto& report : windows) {
        check_probe_identity(report, profile);
        require(integer(report, "requests", endurance_requests) && integer(report, "success", endurance_requests) &&
                integer(report, "failure", 0) && number(report, "error_rate") == 0 &&
                number(report, "concurrency") == 4 && number(report, "configured_rate_per_second") == 8,
                "Unsafe, failed or incomplete endurance workload");
        const auto p50 = number(report, "p50_ms");
        const auto p95 = number(report, "p95_ms");
        const auto p99 = number(report, "p99_ms");
        const auto maximum = number(report, "max_ms");
        const auto elapsed = number(report, "elapsed_seconds");
        const auto rps = number(report, "successful_requests_per_second");
        const auto before = number(report, "target_rss_before_kib");
        const auto after = number(report, "target_rss_after_kib");
        (void)number(report, "target_cpu_mean_percent_one_core");
        require(p50 <= p95 && p95 <= p99 && p99 <= maximum && elapsed > 0 && rps > 0 &&
                before > 0 && after > 0 && consistent_throughput(rps, endurance_requests / elapsed),
                "Inconsistent endurance measurement");
        max_p99 = std::max(max_p99, p99);
        min_rps = std::min(min_rps, rps);
        peak_rss = std::max(peak_rss, after);
        min_rss_before = std::min(min_rss_before, before);
    }
    const auto allowed_p99 = std::max(profile == "adc" ? 200.0 : 500.0, baseline_p99 * 10);
    const auto allowed_rps = baseline_rps * 0.4;
    const auto rss_growth = std::max(0.0, peak_rss - min_rss_before);
    return {{"windows", endurance_windows}, {"total_requests", endurance_windows * endurance_requests},
            {"concurrency", 4}, {"configured_rate_per_second", 8},
            {"baseline_p99_ms", baseline_p99}, {"observed_max_p99_ms", max_p99},
            {"baseline_rps", baseline_rps}, {"observed_min_rps", min_rps},
            {"baseline_rss_after_kib", baseline_rss}, {"observed_peak_rss_kib", peak_rss},
            {"observed_rss_growth_kib", rss_growth}, {"errors", 0}, {"max_ci_p99_ms", allowed_p99},
            {"min_ci_rps", std::round(allowed_rps * 1000) / 1000}, {"max_ci_rss_growth_kib", 32768},
            {"ci_regression_gate_passed", max_p99 <= allowed_p99 && min_rps >= allowed_rps && rss_growth <= 32768}};
}
} // namespace

std::string required_source_sha(std::string sha) {
    require(hex_string(sha, 40) && sha != std::string(40, '0'), "Exact nonzero source commit SHA required");
    return sha;
}

Json evaluate_stage1_performance(const Json& policy, const Json& evidence) {
    require(integer(policy, "schema", 1) && integer(evidence, "schema", 1), "Unsupported evidence or policy schema");
    const auto& target = member(evidence, "target");
    require(member(target, "os") == "Debian" && member(target, "release") == "13" &&
            member(target, "cpu") == "Intel Xeon D-1521" && integer(target, "logical_threads", 8) &&
            integer(target, "memory_mib", 31997) && member(target, "isolated") == true &&
            member(target, "systemd") == true, "Not the documented Debian 13 Xeon D-1521 target host");
    const auto sha = member(target, "commit_sha").get<std::string>();
    require(hex_string(sha, 40), "Missing exact build commit SHA");
    require(utc_time(member(policy, "approved_before_utc")) < utc_time(member(evidence, "measurement_started_utc")),
            "Acceptance limits must predate the measurement");

    const auto& limits = member(policy, "profiles");
    const auto& reports = member(evidence, "profiles");
    require(limits.is_object() && reports.is_object() && limits.size() == performance_profiles.size() &&
            reports.size() == performance_profiles.size(), "All four profiles and policies are mandatory");
    Json failures = Json::array();
    for (const auto* profile : performance_profiles) {
        if (!stage1_profile(member(reports, profile), member(limits, profile), profile)) {
            failures.push_back(profile);
        }
    }
    const auto& resources = member(evidence, "resources");
    for (const auto& [observed, threshold] : {std::pair{"cpu_peak_percent", "max_cpu_percent"},
            std::pair{"rss_peak_kib", "max_rss_kib"}, std::pair{"mariadb_peak_threads", "max_mariadb_threads"},
            std::pair{"mariadb_errors", "max_mariadb_errors"}}) {
        if (number(resources, observed) > number(policy, threshold)) {
            failures.push_back(observed);
        }
    }
    return {{"schema", 1}, {"commit_sha", sha}, {"numerical_thresholds_met", failures.empty()},
            {"failed_checks", failures}, {"capacity_claim", false}, {"release_approved", false},
            {"requires_independent_operator_review", true}};
}

Json compare_stage4_endurance(std::string_view image, const Json& runs, const Json& baseline) {
    require(integer(baseline, "schema", 1) &&
            member(baseline, "source_sha") == "96c3f873c2c94ea5e252b7db7e9b007b470330c2" &&
            member(baseline, "workflow_run") == 45283779224LL &&
            member(baseline, "workload") == Json{{"requests", 12}, {"rate", 4}, {"concurrency", 2}},
            "Unexpected Stage I baseline provenance");
    const auto& reference = member(member(baseline, "profiles"), image);
    require(runs.is_object() && runs.size() == 2, "Missing ADC/ADCS endurance profile");
    Json evidence = Json::object();
    for (const auto* profile : {"adc", "adcs"}) {
        evidence[profile] = endurance_profile(profile, member(runs, profile), member(reference, profile));
    }
    return {{"schema", 1}, {"evidence", "hosted-ubuntu-loopback-endurance"}, {"os", image},
            {"baseline_sha", baseline.at("source_sha")}, {"baseline_run", baseline.at("workflow_run")},
            {"baseline_workload", baseline.at("workload")}, {"profiles", evidence}, {"production_capacity_claim", false},
            {"ci_regression_gate_passed", evidence.at("adc").at("ci_regression_gate_passed") == true &&
                                          evidence.at("adcs").at("ci_regression_gate_passed") == true},
            {"note", "Stage I used 12 requests per profile and Stage IV uses three 32-request windows per profile. "
                     "The 216 total ADC/ADCS connections stay below the default per-IP 256 admissions/minute. "
                     "API/WebAdmin lack comparable Stage I request-level measurements."}};
}
} // namespace beta_test
