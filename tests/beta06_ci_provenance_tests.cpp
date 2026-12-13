#include "beta_evidence.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        const std::string sha(40, 'a');
        constexpr auto suite = "cpp-ubuntu-22.04-Debug";
        const Json report{{"schema", 1}, {"suite", suite}, {"commit_sha", sha}, {"state", "passed"},
                          {"tests", 120}, {"failures", 0}, {"skipped", 0}};
        for (const std::string release : {"22.04", "24.04", "26.04"}) {
            const auto image = "ubuntu-" + release;
            const auto result = ci_provenance(report, sha, suite, image, "github-hosted", release);
            require(result.at("source_sha") == sha && result.at("os_image") == image &&
                    result.at("production_attestation") == false);
        }
        const auto check = [&](const Json& value, std::string_view head, std::string_view group = "cpp-ubuntu-22.04-Debug",
                               std::string_view image = "ubuntu-22.04", std::string_view runner = "github-hosted",
                               std::string_view release = "22.04") {
            return ci_provenance(value, head, group, image, runner, release);
        };
        rejects([&] { check(report, std::string(40, 'b')); }, "Wrong-head");
        for (const auto& invalid : {std::string{}, std::string(40, '0'), std::string(39, 'a'), std::string(40, 'A')}) {
            rejects([&] { check(report, invalid); });
        }
        const std::vector<Json> mutations{{{"state", "failed"}}, {{"state", "not-run"}}, {{"failures", 1}},
            {{"skipped", 1}}, {{"tests", 0}}, {{"tests", true}}, {{"schema", true}}, {{"skipped", false}},
            {{"tests", -1}}, {{"state", "passed "}}, {{"notes", "unknown"}}};
        for (const auto& changes : mutations) {
            auto altered = report;
            altered.update(changes);
            rejects([&] { check(altered, sha); });
        }
        auto missing = report;
        missing.erase("failures");
        rejects([&] { check(missing, sha); });
        rejects([&] { check(report, sha, suite, "ubuntu-20.04"); });
        rejects([&] { check(report, sha, suite, "debian-13"); });
        rejects([&] { check(report, sha, suite, "ubuntu-22.04", "self-hosted"); });
        rejects([&] { check(report, sha, suite, "ubuntu-22.04", "github-hosted", "24.04"); });
        rejects([&] { check(report, sha, "cpp-ubuntu-22.04-Release"); });
        rejects([&] { check(report, sha, "../../leak"); });
    });
}
