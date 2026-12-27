#pragma once

#include "beta08_github_evidence.hpp"
#include "beta_qualification.hpp"

namespace beta_test {
inline const std::string evidence_sha(40, 'a');

inline Json github_fixture(std::string_view branch = beta08_branch, std::string_view event = "pull_request",
                           std::string_view repository = historical_repository) {
    Json data = Json::object();
    data["/branches/" + std::string(branch)] = {{"name", branch}, {"commit", {{"sha", evidence_sha}}}};
    Json runs = Json::array();
    std::uint64_t id = 700;
    constexpr int attempt = 2;
    constexpr int repo_id = 12345;
    const Json repo{{"id", repo_id}, {"full_name", repository}};
    for (const auto& [workflow, names] : github_workflows(repository, branch)) {
        ++id;
        runs.push_back({{"id", id}, {"run_attempt", attempt}, {"path", ".github/workflows/" + workflow + "@refs/pull/241/merge"},
            {"head_sha", evidence_sha}, {"head_branch", branch}, {"event", event}, {"repository", repo}, {"head_repository", repo},
            {"status", "completed"}, {"conclusion", "success"}});
        Json jobs = Json::array();
        auto job_id = id * 100;
        for (const auto& name : names) {
            std::string_view image = "ubuntu-24.04";
            for (const auto* candidate : ubuntu_images) {
                if (name.ends_with(candidate)) {
                    image = candidate;
                }
            }
            jobs.push_back({{"id", ++job_id}, {"name", name}, {"head_sha", evidence_sha}, {"head_branch", branch},
                {"run_id", id}, {"run_attempt", attempt}, {"labels", {image}},
                {"started_at", "2026-11-24T20:00:00Z"}, {"completed_at", "2026-11-24T20:05:00Z"},
                {"status", "completed"}, {"conclusion", "success"}});
        }
        data[jobs_endpoint(id, attempt)] = {{"total_count", jobs.size()}, {"jobs", jobs}};
        Json artifacts = Json::array();
        auto artifact_id = id * 100;
        for (const auto& name : github_artifacts(workflow, id, attempt)) {
            artifacts.push_back({{"id", ++artifact_id}, {"name", name}, {"digest", "sha256:" + std::string(64, 'b')},
                {"expired", false}, {"size_in_bytes", 100}, {"created_at", "2026-11-24T20:04:00Z"},
                {"workflow_run", {{"id", id}, {"repository_id", repo_id}, {"head_repository_id", repo_id},
                    {"head_sha", evidence_sha}, {"head_branch", branch}}}});
        }
        data[artifacts_endpoint(id)] = {{"total_count", artifacts.size()}, {"artifacts", artifacts}};
    }
    data[runs_endpoint(evidence_sha)] = {{"total_count", runs.size()}, {"workflow_runs", runs}};
    return data;
}

inline std::uint64_t workflow_id(const Json& data, std::string_view workflow) {
    for (const auto& run : data.at(runs_endpoint(evidence_sha)).at("workflow_runs")) {
        if (run.at("path").get_ref<const std::string&>().starts_with(".github/workflows/" + std::string(workflow) + "@")) {
            return run.at("id").get<std::uint64_t>();
        }
    }
    throw std::runtime_error("Missing workflow fixture");
}
} // namespace beta_test
