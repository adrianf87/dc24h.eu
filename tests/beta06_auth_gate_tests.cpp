#include "beta06_auth_gate.hpp"

#include <iostream>
#include <limits>

using Json = nlohmann::json;

int main() {
    try {
        const std::string sha(40, 'b');
        constexpr auto image = "ubuntu-22.04";
        const Json report = {
            {"schema", 1}, {"source_sha", sha}, {"os_image", image},
            {"evidence", "real-account-admin-node-apache-authenticated-totp"},
            {"maintenance_mode", true}, {"hub_readonly_boundary_verified", true}, {"requests", 24},
            {"success", 24}, {"failure", 0}, {"concurrency", 2}, {"request_spacing_ms", 1100},
            {"batch_spacing_ms", 2200}, {"elapsed_seconds", 3.2}, {"successful_requests_per_second", 7.5},
            {"p50_ms", 10}, {"p95_ms", 25}, {"p99_ms", 35}, {"max_ms", 35}, {"max_ci_p99_ms", 2000},
            {"rss_before_kib", {{"account_admin", 9000}, {"gateway", 20000}, {"apache", 6000}}},
            {"rss_after_kib", {{"account_admin", 9001}, {"gateway", 20200}, {"apache", 6000}}},
            {"cpu_mean_percent_one_core", 12.5}, {"synthetic_credentials_only", true},
            {"passkey_browser_flow_exercised", false}, {"capacity_claim", false}, {"production_sla_claim", false},
        };
        const auto result = beta06::validate_auth_report(report, sha, image);
        if (result.at("ci_regression_gate_passed") != true || result.at("production_capacity_claim") != false) {
            throw std::runtime_error("Valid observations did not produce the expected gate result");
        }
        auto guest = report;
        guest["os_image"] = "debian-13";
        if (beta06::validate_debian_auth_report(guest, sha, "debian-13").at("ci_regression_gate_passed") != true) {
            throw std::runtime_error("Valid Debian guest evidence refused");
        }
        bool refused = false;
        try {
            (void)beta06::validate_auth_report(guest, sha, "debian-13");
        } catch (const std::invalid_argument&) {
            refused = true;
        }
        if (!refused) throw std::runtime_error("Debian evidence accepted as native Ubuntu");
        const std::pair<const char*, Json> invalid[] = {
            {"source_sha", std::string(40, 'c')}, {"os_image", "ubuntu-24.04"},
            {"evidence", "synthetic-upstream-only"}, {"capacity_claim", true},
            {"passkey_browser_flow_exercised", true}, {"requests", 12}, {"concurrency", 4},
            {"request_spacing_ms", 0}, {"batch_spacing_ms", 100}, {"success", 23}, {"failure", 1},
            {"successful_requests_per_second", 700}, {"p50_ms", 90}, {"p99_ms", 2100},
            {"p99_ms", std::numeric_limits<double>::quiet_NaN()}, {"cpu_mean_percent_one_core", nullptr},
            {"rss_after_kib", {{"account_admin", 4}, {"gateway", 5}}},
            {"rss_before_kib", {{"account_admin", 0}, {"gateway", 1}, {"apache", 1}}},
            {"maintenance_mode", false}, {"hub_readonly_boundary_verified", false},
        };
        for (const auto& [key, value] : invalid) {
            auto item = report;
            item[key] = value;
            if (item.at("p99_ms").is_number_integer() && item.at("p99_ms") > item.at("max_ms")) {
                item["max_ms"] = item.at("p99_ms");
            }
            try {
                (void)beta06::validate_auth_report(item, sha, image);
            } catch (const std::invalid_argument&) {
                continue;
            }
            throw std::runtime_error(std::string("Gate accepted changed field ") + key);
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
