#pragma once

#include "ci_tool_common.hpp"

namespace ci_provenance {
inline ci_tool::Json validate(const ci_tool::Json& report, const std::string& sha,
                              const std::string& suite, const std::string& image,
                              const std::string& environment, const std::string& release) {
    using ci_tool::require;
    require(ci_tool::valid_sha(sha, true), "Exact nonzero source SHA is required");
    require(ci_tool::valid_suite(suite), "Invalid CI suite");
    require(ci_tool::ubuntu_image(image) && release == image.substr(7),
            "Required Ubuntu image does not match the running OS");
    require(environment == "github-hosted", "Expected GitHub-hosted Ubuntu evidence");
    require(report.is_object() && report.size() == 7 &&
            report.contains("schema") && report.contains("suite") &&
            report.contains("commit_sha") && report.contains("state") &&
            report.contains("tests") && report.contains("failures") &&
            report.contains("skipped"), "Incomplete or unreviewed CI result shape");
    const auto& tests = report.at("tests");
    const auto& failures = report.at("failures");
    const auto& skipped = report.at("skipped");
    require(report.at("schema").is_number_integer() && report.at("schema") == 1 &&
            report.at("commit_sha") == sha && report.at("suite") == suite &&
            report.at("state") == "passed" && tests.is_number_integer() && tests > 0 &&
            failures.is_number_integer() && failures == 0 &&
            skipped.is_number_integer() && skipped == 0,
            "Wrong-head, skipped or failed CI evidence");
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
            {"suite", suite}, {"result", "passed"}, {"tests", tests},
            {"production_attestation", false}};
}
} // namespace ci_provenance
