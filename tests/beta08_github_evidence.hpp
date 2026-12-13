#pragma once

#include "beta_test_support.hpp"

#include <map>
#include <set>

namespace beta_test {
inline constexpr auto historical_repository = "adrianf87/dc24h.eu-high-starter";
inline constexpr auto twilight_repository = "adrianf87/dc24h.eu-twilight";
inline constexpr auto beta08_branch = "beta-0.8.x-stage-full";
inline constexpr auto beta09_branch = "beta-0.9.x-stage-full";
inline constexpr auto fix_pass_branch = "beta-0.9.x-stage-full-fix-pass";
inline constexpr auto twilight_branch = "fix/twilight-ci-repository-identity";
inline constexpr int historical_pr = 243;

using GitHubGet = std::function<Json(const std::string&)>;
using ArtifactCallback = std::function<void(const Json&)>;
using WorkflowMatrix = std::map<std::string, std::set<std::string>>;

WorkflowMatrix github_workflows(std::string_view repository, std::string_view branch);
std::set<std::string> github_artifacts(std::string_view workflow, std::uint64_t run_id, std::uint64_t attempt);
std::string runs_endpoint(std::string_view sha);
std::string jobs_endpoint(std::uint64_t run, std::uint64_t attempt);
std::string artifacts_endpoint(std::uint64_t run);

Json github_evidence(const GitHubGet& get, std::string_view sha, std::string_view branch = beta08_branch,
                     std::string_view event = "pull_request", std::string_view repository = historical_repository,
                     const ArtifactCallback& check_artifact = {});
} // namespace beta_test
