#pragma once

#include "beta_test_support.hpp"

#include <array>
#include <optional>

namespace beta_test {
inline constexpr std::array performance_profiles{"adc", "adcs", "webadmin", "api"};
inline constexpr int endurance_windows = 3;
inline constexpr int endurance_requests = 32;

std::string required_source_sha(std::string sha);
Json evaluate_stage1_performance(const Json& policy, const Json& evidence);
Json compare_stage4_endurance(std::string_view image, const Json& runs, const Json& baseline);

struct ProbeOptions {
    std::string profile;
    unsigned port = 0;
    int requests = 25;
    int rate = 2;
    int concurrency = 2;
    double timeout = 4;
    fs::path ca_file;
    fs::path cookie_file;
    std::optional<pid_t> target_pid;
};

struct ProbeSample {
    bool success;
    double milliseconds;
    std::string reason;
};

ProbeOptions probe_arguments(const std::vector<std::string>& arguments);
bool adc_greeting(const std::function<std::string(std::size_t)>& receive);
bool valid_http_response(std::string_view profile, long status, std::string_view mime, std::string_view body);
std::string private_probe_cookie(const fs::path& path);
Json summarize_probe(const ProbeOptions& options, const std::vector<ProbeSample>& samples, double elapsed,
                     std::optional<long> rss_before = {}, std::optional<long> rss_after = {},
                     std::optional<double> cpu_before = {}, std::optional<double> cpu_after = {});
Json run_stage4_probe(const ProbeOptions& options);
} // namespace beta_test
