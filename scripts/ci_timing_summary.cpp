// Bounded, redacted wall-clock CTest/browser duration reporting (not capacity).
#include "ci_tool_common.hpp"

#include <iostream>
#include <map>

namespace {
double round_three(double value) { return std::nearbyint(value * 1000) / 1000; }

double percentile(std::vector<double> values, double fraction) {
    std::sort(values.begin(), values.end());
    const auto rank = static_cast<std::size_t>(std::ceil(values.size() * fraction)) - 1;
    return round_three(values[rank] * 1000);
}

ci_tool::Json suite(const ci_tool::fs::path& path, bool ctest) {
    ci_tool::Json result{{"state", "not-run"}, {"tests", 0}, {"failures", 0},
                         {"skipped", 0}, {"groups", ci_tool::Json::object()}};
    if (!ci_tool::fs::is_regular_file(path)) return result;
    ci_tool::XmlDocument document(ci_tool::read_file(path, 10 * 1024 * 1024));
    const auto cases = document.cases();
    const std::vector<std::string> groups{"database", "apache2", "api", "adc", "adcs", "systemd", "remote", "beta"};
    std::map<std::string, std::vector<double>> durations;
    int failures = 0, skipped = 0;
    for (const auto index : cases) {
        const auto& item = document.nodes[index];
        const auto time = item.attrs.find("time");
        ci_tool::require(time != item.attrs.end(), "Invalid or missing test duration");
        std::size_t end = 0;
        const double seconds = std::stod(time->second, &end);
        ci_tool::require(end == time->second.size() && std::isfinite(seconds) &&
                         seconds >= 0 && seconds <= 7200, "Invalid or missing test duration");
        std::string group = "browser";
        if (ctest) {
            const auto name = item.attrs.find("name");
            const std::string prefix = name == item.attrs.end() ? "" :
                name->second.substr(0, name->second.find('.'));
            group = std::find(groups.begin(), groups.end(), prefix) != groups.end() ? prefix : "other";
        }
        durations[group].push_back(seconds);
        failures += document.child_tag(index, "failure") || document.child_tag(index, "error");
        skipped += document.child_tag(index, "skipped");
    }
    for (const auto& [name, values] : durations) {
        double sum = 0;
        for (const auto seconds : values) sum += seconds;
        result["groups"][name] = {{"count", values.size()}, {"p50_test_ms", percentile(values, 0.5)},
                                    {"p95_test_ms", percentile(values, 0.95)},
                                    {"p99_test_ms", percentile(values, 0.99)},
                                    {"total_test_seconds", round_three(sum)}};
    }
    result["state"] = failures || skipped ? "failed" : "passed";
    result["tests"] = cases.size();
    result["failures"] = failures;
    result["skipped"] = skipped;
    return result;
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--ctest", "--browser", "--os", "--sha", "--output"});
        ci_tool::require(ci_tool::ubuntu_image(args.at("--os")), "Only hosted Ubuntu CI is supported");
        ci_tool::require(ci_tool::valid_sha(args.at("--sha")), "Exact source SHA is required");
        const auto ctest = suite(args.at("--ctest"), true);
        const auto browser = suite(args.at("--browser"), false);
        ci_tool::Json result{{"schema", 1}, {"os", args.at("--os")},
                             {"commit_sha", args.at("--sha")},
                             {"evidence", "hosted-ubuntu-test-duration-only"},
                             {"ctest", ctest}, {"browser", browser},
                             {"capacity_claim", false}, {"target_hardware_accepted", false}};
        ci_tool::write_exclusive(args.at("--output"), result);
        std::cout << "Ubuntu CI timing summary saved: CTest " << ctest.at("state").get<std::string>()
                  << ", browser " << browser.at("state").get<std::string>()
                  << "; no capacity claim\n";
        return ctest.at("state") == "passed" && browser.at("state") == "passed" ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << "Timing evidence rejected: " << error.what() << '\n';
        return 2;
    }
}
