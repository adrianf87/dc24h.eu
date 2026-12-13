#include "beta_qualification_fixtures.hpp"

#include <limits>

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Expected transport window fixture");
        const auto data = Json::parse(read_file(argv[1]));
        const auto result = ubuntu_performance(fixture_sha, fixture_image, data.at(0), data.at(1));
        const auto& profiles = result.at("profiles");
        require(profiles.size() == 3 && profiles.contains("adc") && profiles.contains("adcs") &&
                profiles.contains("authenticated_https") && profiles.at("adc").at("samples") == 96 &&
                profiles.at("authenticated_https").at("samples") == 24 &&
                result.at("production_capacity_or_sla_claim") == false &&
                result.at("across_protocol_rps_directly_comparable") == false, "Invalid transport summary");

        using Mutation = void (*)(Json&, Json&, Json&, Json&);
        for (const Mutation damage : {
                 +[](Json& adc, Json&, Json&, Json&) { adc["source_sha"] = other_sha; },
                 +[](Json& adc, Json&, Json&, Json&) { adc["windows"]["adcs"].erase(2); },
                 +[](Json&, Json& row, Json&, Json&) { row["p99_ms"] = 2000; },
                 +[](Json&, Json& row, Json&, Json&) { row["successful_requests_per_second"] = 100; },
                 +[](Json&, Json&, Json&, Json& row) { row["failure"] = 1; },
                 +[](Json&, Json&, Json&, Json& row) { row["rss_before_kib"]["apache"] = nullptr; },
                 +[](Json&, Json&, Json&, Json& row) { row["rate_limit_safe_batch_spacing_ms"] = 0; },
                 +[](Json&, Json& row, Json&, Json&) { row["p99_ms"] = 1; },
                 +[](Json&, Json& row, Json&, Json&) { row["latency_samples_ms"] = std::vector<int>(32, 1); },
                 +[](Json&, Json&, Json&, Json& row) { row["p50_ms"] = 0; },
                 +[](Json&, Json&, Json&, Json& row) { row["latency_samples_ms"] = std::vector<int>(7, 20); },
                 +[](Json&, Json&, Json&, Json& row) { row["cpu_mean_percent_one_core_by_process"]["gateway"] = 0; }}) {
            auto adc = data.at(0), https = data.at(1);
            damage(adc, adc["windows"]["adc"][0], https, https["beta07_three_windows"][0]);
            rejects([&] { (void)ubuntu_performance(fixture_sha, fixture_image, adc, https); });
        }
    });
}
