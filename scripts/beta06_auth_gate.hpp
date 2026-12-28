#pragma once

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cmath>
#include <stdexcept>
#include <string_view>

namespace beta06 {

inline bool valid_source_sha(std::string_view sha) {
    return sha.size() == 40 && sha.find_first_not_of("0123456789abcdef") == sha.npos &&
           sha.find_first_not_of('0') != sha.npos;
}

inline nlohmann::json validate_auth_report_impl(const nlohmann::json& report, std::string_view sha,
                                           std::string_view image, bool debian_guest) {
    using Json = nlohmann::json;
    const auto member = [](const Json& object, std::string_view name) -> const Json& {
        static const Json missing;
        const auto it = object.find(name);
        return it == object.end() ? missing : *it;
    };
    const auto check = [](bool condition, const char* message) {
        if (!condition) {
            throw std::invalid_argument(message);
        }
    };
    const Json workload = {{"requests", 24}, {"concurrency", 2}, {"max_ci_p99_ms", 2000},
                           {"request_spacing_ms", 1100}, {"batch_spacing_ms", 2200}};
    check(valid_source_sha(sha), "Invalid source SHA");
    check((debian_guest ? (image == "debian-11" || image == "debian-12" || image == "debian-13") :
          (image == "ubuntu-22.04" || image == "ubuntu-24.04" || image == "ubuntu-26.04")) &&
          member(report, "schema") == 1 && member(report, "source_sha") == sha &&
          member(report, "os_image") == image &&
          member(report, "evidence") == "real-account-admin-node-apache-authenticated-totp" &&
          member(report, "maintenance_mode") == true && member(report, "hub_readonly_boundary_verified") == true &&
          member(report, "synthetic_credentials_only") == true && member(report, "passkey_browser_flow_exercised") == false &&
          member(report, "capacity_claim") == false && member(report, "production_sla_claim") == false,
          "Unverifiable real-authenticated workload provenance");

    auto counters = workload;
    counters.update(Json{{"success", 24}, {"failure", 0}});
    for (const auto& [key, expected] : counters.items()) {
        const auto& actual = member(report, key);
        check(actual.is_number_integer() && actual == expected, "Incomplete or changed authenticated workload");
    }
    for (const auto* key : {"elapsed_seconds", "successful_requests_per_second", "p50_ms", "p95_ms",
                            "p99_ms", "max_ms", "cpu_mean_percent_one_core"}) {
        const auto& actual = member(report, key);
        check(actual.is_number() && std::isfinite(actual.get<double>()) && actual.get<double>() >= 0,
              "Missing or fabricated timing/CPU metrics");
    }
    const auto elapsed = report.at("elapsed_seconds").get<double>();
    const auto throughput = report.at("successful_requests_per_second").get<double>();
    const auto expected_throughput = workload.at("requests").get<double>() / elapsed;
    check(elapsed > 0 && throughput > 0 && std::isfinite(expected_throughput) &&
          report.at("p50_ms") <= report.at("p95_ms") && report.at("p95_ms") <= report.at("p99_ms") &&
          report.at("p99_ms") <= report.at("max_ms") &&
          std::abs(throughput - expected_throughput) <= std::max(0.005, 0.01 * std::max(throughput, expected_throughput)),
          "Inconsistent successful latency/throughput evidence");
    for (const auto* kind : {"rss_before_kib", "rss_after_kib"}) {
        const auto& values = member(report, kind);
        check(values.is_object() && values.size() == 3, "Incomplete or fabricated process RSS evidence");
        for (const auto* process : {"account_admin", "gateway", "apache"}) {
            const auto& actual = member(values, process);
            check(actual.is_number_integer() && actual > 0, "Incomplete or fabricated process RSS evidence");
        }
    }
    check(report.at("p99_ms") <= workload.at("max_ci_p99_ms"), "Real authenticated API p99 regression");
    return {{"schema", 1}, {"os_image", image}, {"source_sha", sha}, {"workload", workload},
            {"ci_regression_gate_passed", true}, {"baseline_kind", "beta06-equivalent-real-auth-workload"},
            {"production_capacity_claim", false}};
}

inline nlohmann::json validate_auth_report(const nlohmann::json& report, std::string_view sha,
                                         std::string_view image) {
    return validate_auth_report_impl(report, sha, image, false);
}

inline nlohmann::json validate_debian_auth_report(const nlohmann::json& report, std::string_view sha,
                                                std::string_view image) {
    return validate_auth_report_impl(report, sha, image, true);
}

} // namespace beta06
