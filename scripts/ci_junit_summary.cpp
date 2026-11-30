// Redacted CTest JUnit summary: never disclose testcase names or failure text.
#include "ci_tool_common.hpp"

#include <iostream>

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv, {"--junit", "--output", "--suite", "--sha"});
        const auto& suite = args.at("--suite");
        ci_tool::require(ci_tool::valid_suite(suite), "Invalid suite identifier");
        ci_tool::require(ci_tool::valid_sha(args.at("--sha")), "Invalid commit SHA");
        ci_tool::Json result{{"schema", 1}, {"suite", suite}, {"commit_sha", args.at("--sha")},
                             {"state", "not-run"}, {"tests", 0}, {"failures", 0}, {"skipped", 0}};
        if (ci_tool::fs::is_regular_file(args.at("--junit"))) {
            ci_tool::XmlDocument document(ci_tool::read_file(args.at("--junit"), 10 * 1024 * 1024));
            const auto cases = document.cases();
            int failures = 0, skipped = 0;
            for (auto index : cases) {
                failures += document.child_tag(index, "failure") || document.child_tag(index, "error");
                skipped += document.child_tag(index, "skipped");
            }
            result["state"] = (failures || skipped) ? "failed" : "passed";
            result["tests"] = cases.size();
            result["failures"] = failures;
            result["skipped"] = skipped;
        }
        ci_tool::write_exclusive(args.at("--output"), result);
        std::cout << suite << ": " << result.at("state").get<std::string>()
                  << " (" << result.at("tests") << " tests, " << result.at("failures")
                  << " failures, " << result.at("skipped") << " skipped)\n";
        return result.at("state") == "passed" ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << "JUnit evidence rejected: " << error.what() << '\n';
        return 2;
    }
}
