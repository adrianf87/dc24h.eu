#pragma once

#include "beta_test_support.hpp"

#include <array>
#include <set>
#include <tuple>

namespace beta_test {
inline constexpr std::array ubuntu_images{"ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"};
inline constexpr std::array stage1_artifacts{"ncdc_matrix", "real_passkey", "matched_six_store",
    "installed_dpkg_rollback", "three_transport_windows", "bounded_exhaustion", "npm_advisories",
    "action_lock_provenance", "risk_register", "pl_runbook"};
using StageJob = std::tuple<std::string, std::string, std::string>;
const std::set<StageJob>& stage1_jobs();

struct TransportPolicy {
    const char* profile;
    int requests;
    int concurrency;
    double max_p99;
    double min_rps;
    double max_cpu;
    double max_rss_growth;
};

inline constexpr int transport_windows = 3;
inline constexpr std::array transport_policies{
    TransportPolicy{"adc", 32, 4, 500, 2, 400, 65536},
    TransportPolicy{"adcs", 32, 4, 1000, 2, 400, 65536},
    TransportPolicy{"authenticated_https", 8, 2, 2000, 0.2, 400, 131072},
};

bool bounded_number(const Json& value, double minimum, double maximum);
bool evidence_matches(const Json& report, std::string_view sha, std::string_view image, std::string_view filename = {});
void require_matched_v11_recovery(const Json& report);
bool action_pin(const Json& value);
bool npm_version(const Json& value);
Json npm_audit(const Json& raw, std::string_view sha, std::string_view checkout, std::string_view image, int status);
Json supply_inventory(const fs::path& root, std::string_view sha, std::string_view image, std::string_view checkout);
std::string locked_npm_manifest(std::string_view manifest, std::string_view lock);
Json build_chain_audit(const Json& raw, std::string_view sha, std::string_view checkout,
                       std::string_view image, int status, std::string_view lock, std::string_view manifest);
inline constexpr std::size_t max_audit_bytes = 4 * 1024 * 1024;
std::pair<Json, int> collect_full_audit(const fs::path& root, const fs::path& npm);

Json stage1_completion(const Json& manifest, std::string_view sha);
Json ubuntu_performance(std::string_view sha, std::string_view image, const Json& adc, const Json& https);
Json release_candidate(const Json& manifest, std::string_view sha, const fs::path& reports, const fs::path& checkout);
} // namespace beta_test
