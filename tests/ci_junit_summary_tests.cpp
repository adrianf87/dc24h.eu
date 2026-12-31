#include "beta_evidence.hpp"

using namespace beta_test;

namespace {

void stage5_cli_checks(const char* executable, const fs::path& directory, const std::string& sha) {
    const auto run = [&](const char* label, const std::vector<std::string>& identity, std::string_view outcome = "success") {
        std::vector<std::string> arguments{executable, "--sha", sha, "--output", (directory / label).string(),
                                           "--check", "native-run=" + std::string(outcome)};
        arguments.insert(arguments.end(), identity.begin(), identity.end());
        return command(arguments, 5s);
    };
    const auto read_result = [&](const char* label) {
        return Json::parse(read_file(directory / label / "qualification.json"));
    };

    const Json passed{{"PASS", 1}, {"FAIL", 0}, {"SKIP", 0}, {"NOT TESTED", 0}};
    const Json local{{"schema", 1}, {"source_sha", sha}, {"suites", {{"native-run", passed}}}, {"totals", passed}};
    require(run("local", {}).status == 0 && read_result("local") == local,
            "Stage V local evidence changed without workflow identity");

    const std::vector<std::string> identity{"--run-id", "12345678901", "--attempt", "2", "--image", "ubuntu-24.04"};
    auto hosted = local;
    hosted.update(Json{{"run_id", "12345678901"}, {"run_attempt", "2"}, {"runner_image", "ubuntu-24.04"}});
    require(run("hosted", identity).status == 0 && read_result("hosted") == hosted,
            "Stage V report lost workflow identity");

    const Json failed{{"PASS", 0}, {"FAIL", 1}, {"SKIP", 0}, {"NOT TESTED", 0}};
    hosted.update(Json{{"suites", {{"native-run", failed}}}, {"totals", failed}});
    require(run("failed", identity, "failure").status == 1 && read_result("failed") == hosted,
            "Stage V failure report lost workflow identity");

    const std::vector<std::vector<std::string>> invalid{
        {"--run-id", "1", "--attempt", "2"},
        {"--run-id", "1", "--image", "ubuntu-24.04"},
        {"--attempt", "2", "--image", "ubuntu-24.04"},
        {"--run-id", "0", "--attempt", "2", "--image", "ubuntu-24.04"},
        {"--run-id", "01", "--attempt", "2", "--image", "ubuntu-24.04"},
        {"--run-id", "18446744073709551616", "--attempt", "2", "--image", "ubuntu-24.04"},
        {"--run-id", "1", "--attempt", "-2", "--image", "ubuntu-24.04"},
        {"--run-id", "1", "--attempt", "2", "--image", "ubuntu-latest"},
        {"--run-id", "1", "--attempt", "2", "--image", "ubuntu-24.04", "--attempt", "3"},
    };
    for (const auto& options : invalid) {
        require(run("invalid", options).status == 2 && !fs::exists(directory / "invalid"),
                "Stage V published a report with invalid workflow identity");
    }
}

} // namespace

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 3, "Expected the beta evidence and Stage V qualification executables");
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
        for (const auto xml : {"<testsuite />", "<notjunit><testcase/></notjunit>", "<testsuite",
                               "<testsuite><properties><testcase name='stray'/></properties></testsuite>"}) {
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

        // CTest reports disabled cases with no skipped child. Node puts standalone cases directly under testsuites.
        write_private_file(report, R"(<testsuites><testcase name="node-case" />)"
            R"(<testsuite><testsuite><testcase name="ok" status="run" />)"
            R"(<testcase name="disabled" status="disabled"><system-out>Disabled</system-out></testcase>)"
            R"(<testcase name="not-run" status="notrun" />)"
            R"(<testcase name="failed" status="fail" />)"
            R"(<testcase name="unknown" status="unknown" />)"
            R"(</testsuite></testsuite></testsuites>)");
        auto statuses = metadata;
        statuses.update(Json{{"state", "failed"}, {"tests", 6}, {"failures", 2}, {"skipped", 2}});
        require(summarize() == statuses);
        require(qualification_junit(report) == QualificationCases{{"node-case", "PASS"}, {"ok", "PASS"},
            {"disabled", "SKIP"}, {"not-run", "SKIP"}, {"failed", "FAIL"}, {"unknown", "FAIL"}});

        const auto selected = directory.path / "selection.json";
        write_private_file(selected, R"({"tests":[{"name":"ok"},{"name":"disabled"}]})");
        const auto selected_summary = [&] { return ci_ctest_selection_summary(report, selected); };
        rejects(selected_summary);
        write_private_file(report, R"(<testsuite><testcase name="ok" /></testsuite>)");
        rejects(selected_summary, "Incomplete CTest evidence");
        write_private_file(report, R"(<testsuite><testcase name="ok" />)"
            R"(<testcase name="disabled" status="notrun" /></testsuite>)");
        require(selected_summary() == Json{{"registered", 2}, {"passed", 1}, {"failed", 0},
            {"skipped", Json::array({"disabled"})}, {"live_systemd_qualification", false}});
        write_private_file(report, R"(<testsuite><testcase name="ok" />)"
            R"(<testcase name="disabled"><error /></testcase></testsuite>)");
        rejects(selected_summary);
        write_private_file(report, R"(<testsuite><testcase name="ok" />)"
            R"(<testcase name="disabled" status="fail"><skipped /></testcase></testsuite>)");
        rejects(selected_summary);
        stage5_cli_checks(argv[2], directory.path, sha);
    });
}
