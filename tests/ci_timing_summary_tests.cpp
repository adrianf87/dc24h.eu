#include "beta_evidence.hpp"

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Expected the beta evidence executable");
        const TestDirectory directory("dc24h-ci-timing-summary");
        const auto ctest = directory.path / "ctest.xml";
        const auto browser = directory.path / "browser.xml";
        const std::string sha(40, 'a');
        const auto summarize = [&] { return ci_timing_summary(ctest, browser, "ubuntu-24.04", sha); };

        const auto missing = summarize();
        require(missing.at("ctest") == missing.at("browser"));
        require(missing.at("ctest").at("state") == "not-run");
        for (const auto xml : {"<testsuite />", "<testsuite><testcase name='x'/></testsuite>",
                               "<testsuite><testcase time='NaN'/></testsuite>"}) {
            write_private_file(ctest, xml);
            rejects(summarize);
        }
        rejects([&] { ci_timing_summary(ctest, browser, "debian-13", sha); }, "Only hosted Ubuntu");
        rejects([&] { ci_timing_summary(ctest, browser, "ubuntu-24.04", "unknown"); }, "Exact source commit SHA");

        write_private_file(ctest, R"(<testsuite><testcase name="database.process" time="0.1" />)"
            R"(<testcase name="api.private-account-secret" time="0.4">)"
            R"(<failure message="cookie=private">private-token</failure></testcase></testsuite>)");
        write_private_file(browser, R"(<testsuites><testsuite><testcase name="user@example.test" time="0.2" />)"
            R"(</testsuite></testsuites>)");
        const auto report = summarize();
        require(report.at("ctest").at("state") == "failed");
        require(report.at("ctest").at("groups").at("database").at("p95_test_ms") == 100);
        require(report.at("browser").at("groups").at("browser").at("p99_test_ms") == 200);
        require(report.at("capacity_claim") == false && report.at("target_hardware_accepted") == false);
        for (const auto secret : {"private-account-secret", "private-token", "cookie=private", "user@example.test"}) {
            require(report.dump().find(secret) == std::string::npos, "Private JUnit data appeared in timing evidence");
        }

        const auto skipped_report = R"(<testsuite><testcase name="api.process" time="0.1">)"
                                    R"(<skipped /></testcase></testsuite>)";
        write_private_file(ctest, skipped_report);
        write_private_file(browser, R"(<testsuites><testsuite name="example.spec.ts">)"
            R"(<testcase name="recorded" time="0.2" /><testcase name="not run"><skipped /></testcase>)"
            R"(</testsuite></testsuites>)");
        const auto skipped = summarize();
        for (const auto key : {"ctest", "browser"}) {
            require(skipped.at(key).at("state") == "failed" && skipped.at(key).at("skipped") == 1);
        }
        require(skipped.at("browser").at("tests") == 2 &&
            skipped.at("browser").at("groups").at("browser").at("count") == 1 &&
            skipped.at("browser").at("groups").at("browser").at("p99_test_ms") == 200);
        const auto output = directory.path / "timings.json";
        const auto result = command({argv[1], "ci-timing-summary", "--ctest", ctest.string(),
            "--browser", browser.string(), "--os", "ubuntu-24.04", "--sha", sha, "--output", output.string()}, 5s);
        require(result.status == 1 && result.output.find("api.process") == std::string::npos);
        require(Json::parse(read_file(output)) == skipped);
    });
}
