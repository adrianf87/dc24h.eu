#include "beta08_github_fixture.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        const auto check = [](const Json& data, std::string_view branch = beta08_branch,
                              std::string_view event = "pull_request", std::string_view repository = historical_repository) {
            return github_evidence([&](const std::string& path) { return data.at(path); }, evidence_sha, branch, event, repository);
        };
        const auto original = github_fixture();
        const auto result = check(original);
        require(result["verified_workflows"].size() == 4 && result["all_required_hosted_checks_successful"] == true &&
                result["owner_release_approval"] == false && result["merge_authorized"] == false &&
                result["artifact_archive_contents_independently_verified"] == false && result.dump().find("token") == std::string::npos);
        const auto twilight = github_fixture(twilight_branch, "pull_request", twilight_repository);
        const auto twilight_result = check(twilight, twilight_branch, "pull_request", twilight_repository);
        require(twilight_result["repository"] == twilight_repository && twilight_result["verified_workflows"].size() == 5 &&
                twilight_result["verified_workflows"].contains("beta09-stage4-storage.yml") &&
                twilight_result["merge_authorized"] == false);
        rejects([&] { check(twilight, twilight_branch, "pull_request", "someone/unreviewed-repo"); }, "Invalid repository");
        rejects([&] { check(twilight, "main", "pull_request", twilight_repository); }, "Invalid repository");
        rejects([&] { check(twilight, "fix/../wrong", "pull_request", twilight_repository); }, "Invalid repository");
        rejects([&] {
            github_evidence([&](const std::string& path) { return twilight.at(path); }, std::string(40, 'b'),
                            twilight_branch, "pull_request", twilight_repository);
        }, "current development branch HEAD");
        const auto runs = runs_endpoint(evidence_sha);
        auto foreign = twilight;
        foreign[runs]["workflow_runs"][0]["repository"]["full_name"] = historical_repository;
        rejects([&] { check(foreign, twilight_branch, "pull_request", twilight_repository); }, "wrong-repository");
        foreign = twilight;
        foreign[runs]["workflow_runs"][0]["head_repository"]["full_name"] = historical_repository;
        rejects([&] { check(foreign, twilight_branch, "pull_request", twilight_repository); }, "wrong-repository");
        auto stale = twilight;
        stale["/branches/" + std::string(twilight_branch)]["commit"]["sha"] = std::string(40, 'c');
        rejects([&] { check(stale, twilight_branch, "pull_request", twilight_repository); }, "current development branch HEAD");
        const auto main = github_fixture("main", "push", twilight_repository);
        require(check(main, "main", "push", twilight_repository)["verified_workflows"].contains("beta09-stage4-storage.yml"));
        rejects([&] { check(main, "main", "pull_request", twilight_repository); }, "Invalid repository");

        auto fix_pass = github_fixture(fix_pass_branch, "push");
        const auto storage_id = workflow_id(fix_pass, "beta09-stage4-storage.yml");
        require(check(fix_pass, fix_pass_branch, "push")["verified_workflows"].contains("beta09-stage4-storage.yml"));
        fix_pass[jobs_endpoint(storage_id, 2)]["jobs"][0]["conclusion"] = "skipped";
        rejects([&] { check(fix_pass, fix_pass_branch, "push"); }, "skipped");
        const auto wrong_event = github_fixture(fix_pass_branch);
        rejects([&] { check(wrong_event, fix_pass_branch, "push"); }, "workflow run absent");

        const auto build_id = workflow_id(original, "build.yml");
        const auto vm_id = workflow_id(original, "stage4-ubuntu-vm-validation.yml");
        const auto codeql_id = workflow_id(original, "beta07-codeql.yml");
        const auto build_jobs = jobs_endpoint(build_id, 2);
        const auto build_artifacts = artifacts_endpoint(build_id);
        const auto branch_path = "/branches/" + std::string(beta08_branch);
        const std::vector<std::function<void(Json&)>> damage{
            [&](Json& data) { data[runs]["workflow_runs"][0]["status"] = "in_progress"; },
            [&](Json& data) {
                auto& group = data[build_jobs];
                group["jobs"].erase(0);
                group["total_count"] = group["jobs"].size();
            },
            [&](Json& data) { data[build_artifacts]["artifacts"][0]["name"] = "older-attempt-artifact"; },
            [&](Json& data) { data[build_artifacts]["artifacts"][0]["digest"] = nullptr; },
            [&](Json& data) { data[jobs_endpoint(vm_id, 2)]["jobs"][0]["head_sha"] = std::string(40, 'c'); },
            [&](Json& data) { data[jobs_endpoint(codeql_id, 2)]["jobs"][0]["labels"].push_back("self-hosted"); },
            [&](Json& data) { data[build_jobs]["jobs"][0]["run_attempt"] = 1; },
            [&](Json& data) { data[runs]["total_count"] = 100; },
            [&](Json& data) { data[branch_path]["commit"]["sha"] = std::string(40, 'c'); },
            [&](Json& data) { data[build_artifacts]["artifacts"][0]["workflow_run"]["head_branch"] = "main"; },
            [&](Json& data) { data[build_artifacts]["artifacts"][0]["workflow_run"]["repository_id"] = 67890; },
            [&](Json& data) { data[build_artifacts]["artifacts"][0]["workflow_run"]["head_repository_id"] = 67890; },
            [&](Json& data) { data[build_artifacts]["artifacts"][0]["created_at"] = "2026-11-23T20:04:00Z"; },
            [&](Json& data) {
                auto& artifacts = data[build_artifacts]["artifacts"];
                artifacts[1]["id"] = artifacts[0]["id"];
            }
        };
        for (const auto& change : damage) {
            auto data = original;
            change(data);
            rejects([&] { check(data); });
        }
        int run_reads = 0;
        rejects([&] {
            github_evidence([&](const std::string& path) {
                auto response = original.at(path);
                if (path == runs && ++run_reads == 2) {
                    response["workflow_runs"][0]["run_attempt"] = 3;
                }
                return response;
            }, evidence_sha);
        }, "attempt changed");
        int branch_reads = 0;
        rejects([&] {
            github_evidence([&](const std::string& path) {
                auto response = original.at(path);
                if (path == branch_path && ++branch_reads == 2) {
                    response["commit"]["sha"] = std::string(40, 'c');
                }
                return response;
            }, evidence_sha);
        }, "current development branch HEAD");
        require(branch_reads == 2, "Authoritative branch must be read twice");

        auto superseded = original;
        auto& group = superseded[runs];
        auto latest = group["workflow_runs"][0];
        latest["id"] = 901;
        latest["conclusion"] = "failure";
        group["workflow_runs"].push_back(latest);
        group["total_count"] = group["workflow_runs"].size();
        rejects([&] { check(superseded); }, "Pending/failed");
    });
}
