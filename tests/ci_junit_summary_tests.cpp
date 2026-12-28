#include "beta_evidence.hpp"

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Expected the beta evidence executable");
        const TestDirectory directory("dc24h-ci-junit-summary");
        const auto report = directory.path / "ctest.xml";
        const std::string suite = "cpp-ubuntu-24.04-Debug";
        const std::string sha(40, 'a');
        const auto summarize = [&] { return ci_junit_summary(report, suite, sha); };
        const Json metadata{{"schema", 1}, {"suite", suite}, {"commit_sha", sha}};
        auto expected = metadata;
        expected.update(Json{{"state", "not-run"}, {"tests", 0}, {"failures", 0}, {"skipped", 0}});
        require(summarize() == expected);

        write_private_file(report, R"(<testsuite tests="2"><testcase name="ok" />)"
            R"(<testcase name="bad"><failure message="secret-cookie=abc">private response</failure>)"
            R"(</testcase></testsuite>)");
        expected.update(Json{{"state", "failed"}, {"tests", 2}, {"failures", 1}});
        const auto failure = summarize();
        require(failure == expected);
        require(failure.dump().find("secret-cookie") == std::string::npos);
        require(failure.dump().find("private response") == std::string::npos);
        for (const auto xml : {"<testsuite />", "<notjunit><testcase/></notjunit>", "<testsuite"}) {
            write_private_file(report, xml);
            rejects(summarize);
        }

        write_private_file(report, R"(<testsuite tests="2"><testcase name="ok" />)"
            R"(<testcase name="disabled"><skipped /></testcase></testsuite>)");
        expected.update(Json{{"failures", 0}, {"skipped", 1}});
        require(summarize() == expected);
        const auto output = directory.path / "artifacts" / "summary.json";
        const std::vector<std::string> arguments{argv[1], "ci-junit-summary", "--junit", report.string(),
                                                "--output", output.string(), "--suite", suite, "--sha", sha};
        const auto skipped = command(arguments, 5s);
        require(skipped.status == 1 && skipped.output.find("disabled") == std::string::npos);
        require(Json::parse(read_file(output)) == expected);

        write_private_file(report, R"(<testsuites><testsuite><testcase name="same"/></testsuite>)"
            R"(<testsuite><testcase name="same"/></testsuite></testsuites>)");
        const auto passed = summarize();
        require(passed.at("state") == "passed" && passed.at("tests") == 2);
        require(command(arguments, 5s).status != 0, "CLI overwrote existing CI evidence");
        require(Json::parse(read_file(output)) == expected);
        fs::remove(output);
        require(command(arguments, 5s).status == 0, "CLI rejected a passing report");
        require(Json::parse(read_file(output)) == passed);

        const auto selected = directory.path / "selection.json";
        write_private_file(selected, R"({"tests":[{"name":"ok"},{"name":"disabled"}]})");
        const auto selected_summary = [&] { return ci_ctest_selection_summary(report, selected); };
        rejects(selected_summary);
        write_private_file(report, R"(<testsuite><testcase name="ok" />)"
            R"(<testcase name="disabled" status="notrun" /></testsuite>)");
        require(selected_summary() == Json{{"registered", 2}, {"passed", 1}, {"failed", 0},
            {"skipped", Json::array({"disabled"})}, {"live_systemd_qualification", false}});
        write_private_file(report, R"(<testsuite><testcase name="ok" />)"
            R"(<testcase name="disabled"><error /></testcase></testsuite>)");
        rejects(selected_summary);
    });
}
