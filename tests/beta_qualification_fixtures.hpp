#pragma once

#include "beta_qualification.hpp"

namespace beta_test {
inline const std::string fixture_sha(40, 'a');
inline const std::string other_sha(40, 'b');
inline constexpr auto audit_image = "debian-13";
inline constexpr auto fixture_image = "ubuntu-24.04";

inline Json npm_example() {
    return {{"auditReportVersion", 2}, {"metadata", {{"vulnerabilities", {
        {"info", 0}, {"low", 0}, {"moderate", 1}, {"high", 0}, {"critical", 0}, {"total", 1}}}}},
        {"vulnerabilities", {{"synthetic-pkg", {{"severity", "moderate"}, {"name", "private-do-not-log"}}}}}};
}

inline Json complete_stage1_manifest() {
    Json patches = Json::object(), jobs = Json::array(), artifacts = Json::object();
    for (int i = 1; i <= 20; ++i) {
        patches["0.7." + std::to_string(i)] = true;
    }
    for (const auto& [kind, image, config] : stage1_jobs()) {
        jobs.push_back({{"kind", kind}, {"os_image", image}, {"configuration", config}, {"head_sha", fixture_sha},
                        {"status", "completed"}, {"conclusion", "success"}, {"run_id", 1}});
    }
    for (const auto* name : stage1_artifacts) {
        artifacts[name] = true;
    }
    return {{"schema", 1}, {"head_sha", fixture_sha}, {"version", "beta-0.7.20"},
            {"patches", patches}, {"jobs", jobs}, {"artifacts", artifacts}};
}
} // namespace beta_test
