// Offline numeric policy review for isolated Debian 13 Xeon target evidence.
// Passing limits never authorizes capacity claims, deployment or release.
#include "ci_tool_common.hpp"

#include <array>
#include <iostream>
#include <tuple>

namespace {
using ci_tool::Json;

std::tuple<int, int, int, int, int, int, int> utc_timestamp(const Json& value) {
    ci_tool::require(value.is_string(), "A UTC timestamp ending in Z is required");
    const std::string text = value.get<std::string>();
    ci_tool::require(text.size() >= 20 && text.back() == 'Z' && text[4] == '-' &&
                     text[7] == '-' && text[10] == 'T' && text[13] == ':' &&
                     text[16] == ':', "UTC timestamp required");
    const auto digits = [&](std::size_t start, std::size_t count) {
        int result = 0;
        for (std::size_t i = start; i < start + count; ++i) {
            ci_tool::require(i < text.size() && std::isdigit(static_cast<unsigned char>(text[i])),
                             "Invalid UTC timestamp");
            result = result * 10 + text[i] - '0';
        }
        return result;
    };
    const int year = digits(0, 4), month = digits(5, 2), day = digits(8, 2);
    const int hour = digits(11, 2), minute = digits(14, 2), second = digits(17, 2);
    ci_tool::require(month >= 1 && month <= 12 && hour <= 23 && minute <= 59 && second <= 59,
                     "Invalid UTC timestamp");
    const std::array<int, 12> lengths{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const bool leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    ci_tool::require(day >= 1 && day <= lengths[month - 1] + (month == 2 && leap),
                     "Invalid UTC calendar date");
    int nanos = 0;
    if (text.size() > 20) {
        ci_tool::require(text[19] == '.' && text.size() <= 30,
                         "Invalid UTC fractional timestamp");
        for (std::size_t i = 20; i < text.size() - 1; ++i) {
            ci_tool::require(std::isdigit(static_cast<unsigned char>(text[i])),
                             "Invalid UTC fractional timestamp");
            nanos = nanos * 10 + text[i] - '0';
        }
        ci_tool::require(text.size() > 21, "Invalid UTC fractional timestamp");
        for (std::size_t i = text.size() - 21; i < 9; ++i) nanos *= 10;
    }
    return {year, month, day, hour, minute, second, nanos};
}

bool integer(const Json& value, long long low = 0) {
    return value.is_number_integer() && value.get<long long>() >= low;
}

Json evaluate(const Json& policy, const Json& evidence) {
    ci_tool::require(ci_tool::required(policy, "schema") == 1 &&
                     ci_tool::required(evidence, "schema") == 1,
                     "Unsupported evidence or policy schema");
    const auto& target = ci_tool::required(evidence, "target");
    ci_tool::require(ci_tool::required(target, "os") == "Debian" &&
                     ci_tool::required(target, "release") == "13" &&
                     ci_tool::required(target, "cpu") == "Intel Xeon D-1521" &&
                     ci_tool::required(target, "logical_threads") == 8 &&
                     integer(ci_tool::required(target, "logical_threads"), 8) &&
                     ci_tool::required(target, "memory_mib") == 31997 &&
                     integer(ci_tool::required(target, "memory_mib"), 31997) &&
                     ci_tool::required(target, "isolated") == true &&
                     ci_tool::required(target, "isolated").is_boolean() &&
                     ci_tool::required(target, "systemd") == true &&
                     ci_tool::required(target, "systemd").is_boolean(),
                     "Not the documented Debian 13 Xeon D-1521 target host");
    const auto& sha = ci_tool::required(target, "commit_sha");
    ci_tool::require(sha.is_string() && ci_tool::valid_sha(sha.get<std::string>()),
                     "Missing exact build commit SHA");
    ci_tool::require(utc_timestamp(ci_tool::required(policy, "approved_before_utc")) <
                     utc_timestamp(ci_tool::required(evidence, "measurement_started_utc")),
                     "Acceptance limits must predate the measurement");
    const auto& limits = ci_tool::required(policy, "profiles");
    const auto& profiles = ci_tool::required(evidence, "profiles");
    ci_tool::require(limits.is_object() && profiles.is_object() && limits.size() == 4 &&
                     profiles.size() == 4, "All four profiles and policies are mandatory");

    std::vector<std::string> failures;
    for (const std::string name : {"adc", "adcs", "webadmin", "api"}) {
        const auto& report = ci_tool::required(profiles, name.c_str());
        const auto& limit = ci_tool::required(limits, name.c_str());
        ci_tool::require(report.is_object() && limit.is_object(), "Invalid report or limits");
        for (const char* key : {"requests", "success", "failure", "p50_ms", "p95_ms", "p99_ms",
                                "error_rate", "successful_requests_per_second", "elapsed_seconds"})
            ci_tool::number(ci_tool::required(report, key), "Missing or invalid profile metric");
        const auto& requests = ci_tool::required(report, "requests");
        const auto& success = ci_tool::required(report, "success");
        const auto& failure = ci_tool::required(report, "failure");
        const double request_count = requests.get<double>();
        ci_tool::require(ci_tool::required(report, "schema") == 1 &&
                         ci_tool::required(report, "profile") == name &&
                         ci_tool::required(report, "target") == "127.0.0.1 only" &&
                         ci_tool::required(report, "capacity_claim").is_boolean() &&
                         ci_tool::required(report, "capacity_claim") == false &&
                         integer(requests, 1) && requests.get<long long>() <= 1000 &&
                         integer(success, 1) && success.get<double>() <= request_count &&
                         integer(failure) && success.get<double>() + failure.get<double>() == request_count &&
                         ci_tool::required(report, "elapsed_seconds").get<double>() > 0 &&
                         std::abs(ci_tool::required(report, "error_rate").get<double>() -
                             failure.get<double>() / request_count) <= 0.000001 &&
                         ci_tool::required(report, "p50_ms").get<double>() <=
                             ci_tool::required(report, "p95_ms").get<double>() &&
                         ci_tool::required(report, "p95_ms").get<double>() <=
                             ci_tool::required(report, "p99_ms").get<double>(),
                         "Inconsistent profile probe result");
        const double rps = ci_tool::required(report, "successful_requests_per_second").get<double>();
        const double expected_rps = success.get<double>() /
            ci_tool::required(report, "elapsed_seconds").get<double>();
        ci_tool::require(std::abs(rps - expected_rps) <=
                         std::max(0.01 * std::max(std::abs(rps), std::abs(expected_rps)), 0.005),
                         "Fabricated profile throughput");
        for (const char* key : {"max_p95_ms", "max_p99_ms", "max_error_rate", "min_success_rps"})
            ci_tool::number(ci_tool::required(limit, key), "Missing preapproved profile limit");
        if (ci_tool::required(report, "p95_ms") > ci_tool::required(limit, "max_p95_ms") ||
            ci_tool::required(report, "p99_ms") > ci_tool::required(limit, "max_p99_ms") ||
            ci_tool::required(report, "error_rate") > ci_tool::required(limit, "max_error_rate") ||
            ci_tool::required(report, "successful_requests_per_second") <
                ci_tool::required(limit, "min_success_rps")) failures.push_back(name);
    }
    const auto& resources = ci_tool::required(evidence, "resources");
    const std::array<std::pair<const char*, const char*>, 4> checks{{
        {"cpu_peak_percent", "max_cpu_percent"}, {"rss_peak_kib", "max_rss_kib"},
        {"mariadb_peak_threads", "max_mariadb_threads"}, {"mariadb_errors", "max_mariadb_errors"}}};
    for (const auto& [metric, threshold] : checks) {
        ci_tool::number(ci_tool::required(resources, metric), "Missing resource metric");
        ci_tool::number(ci_tool::required(policy, threshold), "Missing resource threshold");
        if (resources.at(metric) > policy.at(threshold)) failures.push_back(metric);
    }
    return {{"schema", 1}, {"commit_sha", sha}, {"numerical_thresholds_met", failures.empty()},
            {"failed_checks", failures}, {"capacity_claim", false}, {"release_approved", false},
            {"requires_independent_operator_review", true}};
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv, {"--policy", "--evidence"});
        const auto result = evaluate(ci_tool::read_json(args.at("--policy")),
                                     ci_tool::read_json(args.at("--evidence")));
        std::cout << ci_tool::compact_json(result) << '\n';
        return result.at("numerical_thresholds_met") == true ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << "Performance evidence rejected: " << error.what() << '\n';
        return 2;
    }
}
