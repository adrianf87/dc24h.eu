#include "beta08_github_evidence.hpp"

#include "beta_qualification.hpp"

#include <charconv>
#include <regex>

namespace beta_test {
namespace {
bool allowed_source(std::string_view repository, std::string_view branch, std::string_view event) {
    if (repository == historical_repository) {
        return ((branch == "main" || branch == fix_pass_branch) && event == "push") ||
               ((branch == beta08_branch || branch == beta09_branch) && event == "pull_request");
    }
    if (repository != twilight_repository) {
        return false;
    }
    if (branch == "main") {
        return event == "push";
    }
    static const std::regex reviewed_branch(R"((fix|rebrand)/[a-z0-9][a-z0-9._/-]{0,94})");
    return event == "pull_request" && std::regex_match(branch.begin(), branch.end(), reviewed_branch) &&
           branch.find("..") == branch.npos && branch.find("//") == branch.npos &&
           !branch.ends_with('/') && !branch.ends_with('.');
}

std::string_view string_field(const Json& value, std::string_view name) {
    const auto& field = member(value, name);
    return field.is_string() ? std::string_view(field.get_ref<const std::string&>()) : std::string_view();
}

std::uint64_t positive_id(const Json& value) {
    require(value.is_number_integer() && (value.is_number_unsigned() ? value.get<std::uint64_t>() > 0
                                                                    : value.get<std::int64_t>() > 0),
            "Invalid positive GitHub API integer");
    return value.get<std::uint64_t>();
}

Json collection(Json response, const char* field) {
    const auto& count = member(response, "total_count");
    const auto& entries = member(response, field);
    require(count.is_number_integer() && count >= 0 && count <= 100 && entries.is_array() && entries.size() == count,
            "Missing, paginated or malformed GitHub API collection");
    return std::move(response.at(field));
}

using Time = std::chrono::sys_time<std::chrono::microseconds>;

Time github_time(std::string_view value) {
    using namespace std::chrono;
    constexpr auto invalid = "Invalid GitHub UTC event timestamp";
    const auto number = [&](std::size_t offset, std::size_t width) {
        unsigned result = 0;
        const auto first = value.data() + offset;
        const auto last = first + width;
        const auto parsed = std::from_chars(first, last, result);
        require(parsed.ec == std::errc{} && parsed.ptr == last, invalid);
        return result;
    };
    require(value.size() >= 20 && value.ends_with('Z') && value[4] == '-' && value[7] == '-' &&
            value[10] == 'T' && value[13] == ':' && value[16] == ':', invalid);
    const auto date = year(static_cast<int>(number(0, 4))) / number(5, 2) / number(8, 2);
    const auto h = number(11, 2), m = number(14, 2), s = number(17, 2);
    require(date.ok() && int(date.year()) > 0 && h < 24 && m < 60 && s < 60, invalid);
    unsigned fraction = 0;
    if (value.size() > 20) {
        require(value[19] == '.' && value.size() >= 22 && value.size() <= 27, invalid);
        const auto digits = value.size() - 21;
        fraction = number(20, digits);
        for (auto i = digits; i < 6; ++i) {
            fraction *= 10;
        }
    }
    return sys_days(date) + hours(h) + minutes(m) + seconds(s) + microseconds(fraction);
}

void verify_branch(const GitHubGet& get, std::string_view sha, std::string_view branch) {
    const auto ref = get("/branches/" + std::string(branch));
    require(member(ref, "name") == branch && member(member(ref, "commit"), "sha") == sha,
            "Source SHA is no longer the current development branch HEAD");
}

const Json& latest_run(const Json& runs, std::string_view workflow, std::string_view sha,
                       std::string_view branch, std::string_view event) {
    const auto expected_path = ".github/workflows/" + std::string(workflow);
    const Json* latest = nullptr;
    std::set<std::uint64_t> ids;
    std::uint64_t latest_id = 0;
    for (const auto& entry : runs) {
        const auto path = string_field(entry, "path");
        if (path.substr(0, path.find('@')) != expected_path || member(entry, "head_sha") != sha ||
            member(entry, "head_branch") != branch || member(entry, "event") != event) {
            continue;
        }
        const auto id = positive_id(member(entry, "id"));
        require(ids.insert(id).second, "Duplicate GitHub workflow run");
        if (id > latest_id) {
            latest = &entry;
            latest_id = id;
        }
    }
    require(latest, "Required exact-head workflow run absent");
    return *latest;
}

std::uint64_t verify_run(const Json& run, std::string_view repository) {
    const auto& base = member(run, "repository");
    const auto& head = member(run, "head_repository");
    require(member(run, "status") == "completed" && member(run, "conclusion") == "success" &&
            member(base, "full_name") == repository && member(head, "full_name") == repository,
            "Pending/failed/wrong-repository workflow run");
    const auto id = positive_id(member(base, "id"));
    require(positive_id(member(head, "id")) == id, "Wrong source repository ID");
    return id;
}

std::pair<Time, Time> verify_jobs(const Json& jobs, const std::set<std::string>& expected,
                                std::string_view sha, std::string_view branch, std::uint64_t run,
                                std::uint64_t attempt) {
    std::set<std::string> found;
    std::set<std::uint64_t> ids;
    auto earliest = Time::max(), latest = Time::min();
    for (const auto& job : jobs) {
        const std::string name(string_field(job, "name"));
        std::string_view image = "ubuntu-24.04";
        for (const auto* candidate : ubuntu_images) {
            if (name.ends_with(candidate)) {
                image = candidate;
                break;
            }
        }
        const auto& labels = member(job, "labels");
        require(expected.contains(name) && found.insert(name).second && member(job, "head_sha") == sha &&
                member(job, "head_branch") == branch && positive_id(member(job, "run_id")) == run &&
                positive_id(member(job, "run_attempt")) == attempt &&
                ids.insert(positive_id(member(job, "id"))).second && member(job, "status") == "completed" &&
                member(job, "conclusion") == "success" && labels.is_array() &&
                std::ranges::any_of(labels, [&](const Json& label) { return label == image; }) &&
                std::ranges::none_of(labels, [](const Json& label) { return label == "self-hosted"; }),
                "Missing, skipped, foreign or non-hosted CI job");
        const auto start = github_time(string_field(job, "started_at"));
        const auto end = github_time(string_field(job, "completed_at"));
        require(end >= start, "Invalid workflow attempt job time window");
        earliest = std::min(earliest, start);
        latest = std::max(latest, end);
    }
    require(found == expected, "Incomplete exact-attempt workflow job matrix");
    return {earliest, latest};
}
} // namespace

WorkflowMatrix github_workflows(std::string_view repository, std::string_view branch) {
    WorkflowMatrix workflows{
        {"build.yml", {"C++ address - ubuntu-24.04", "C++ undefined - ubuntu-24.04", "CI (C++ and WebAdmin)"}},
        {"stage4-ubuntu-vm-validation.yml", {}}, {"beta07-codeql.yml", {}},
        {"beta08-hardening.yml", {"TSAN - ubuntu-24.04", "ADC parser fuzz - ubuntu-24.04"}}
    };
    const bool require_storage = repository == twilight_repository || branch == beta09_branch ||
                                 branch == fix_pass_branch || branch == "main";
    for (const std::string image : ubuntu_images) {
        workflows.at("build.yml").insert({"C++ Debug - " + image, "C++ Release - " + image, "WebAdmin - " + image});
        workflows.at("stage4-ubuntu-vm-validation.yml").insert("Stage IV VM - " + image);
        workflows.at("beta07-codeql.yml").insert("CodeQL C++ and TypeScript - " + image);
        if (require_storage) {
            workflows["beta09-stage4-storage.yml"].insert("Stage IV private storage - " + image);
        }
    }
    return workflows;
}

std::set<std::string> github_artifacts(std::string_view workflow, std::uint64_t run_id, std::uint64_t attempt) {
    const auto suffix = "-" + std::to_string(run_id) + "-" + std::to_string(attempt);
    std::set<std::string> names;
    if (workflow == "build.yml") {
        for (const std::string image : ubuntu_images) {
            names.insert({"cpp-" + image + "-Debug" + suffix, "cpp-" + image + "-Release" + suffix,
                          "beta07-npm-audit-" + image + suffix, "beta08-build-audit-" + image + suffix});
        }
        names.insert({"sanitizer-address" + suffix, "sanitizer-undefined" + suffix});
    } else if (workflow == "stage4-ubuntu-vm-validation.yml") {
        for (const std::string image : ubuntu_images) {
            names.insert("stage4-ubuntu-vm-" + image + suffix);
        }
    } else if (workflow == "beta08-hardening.yml") {
        names.insert({"tsan-evidence" + suffix, "fuzz-evidence" + suffix});
    }
    return names;
}

std::string runs_endpoint(std::string_view sha) {
    return "/actions/runs?head_sha=" + std::string(sha) + "&per_page=100";
}

std::string jobs_endpoint(std::uint64_t run, std::uint64_t attempt) {
    return "/actions/runs/" + std::to_string(run) + "/attempts/" + std::to_string(attempt) + "/jobs?per_page=100";
}

std::string artifacts_endpoint(std::uint64_t run) {
    return "/actions/runs/" + std::to_string(run) + "/artifacts?per_page=100";
}

Json github_evidence(const GitHubGet& get, std::string_view sha, std::string_view branch,
                     std::string_view event, std::string_view repository, const ArtifactCallback& check_artifact) {
    require(hex_string(sha, 40) && sha != std::string(40, '0') && allowed_source(repository, branch, event),
            "Invalid repository, exact source head or development branch");
    verify_branch(get, sha, branch);
    const auto endpoint = runs_endpoint(sha);
    const auto runs = collection(get(endpoint), "workflow_runs");
    const auto workflows = github_workflows(repository, branch);
    Json selected = Json::object();
    std::set<std::uint64_t> artifact_ids;
    for (const auto& [workflow, names] : workflows) {
        const auto& latest = latest_run(runs, workflow, sha, branch, event);
        const auto repository_id = verify_run(latest, repository);
        const auto run = positive_id(member(latest, "id"));
        const auto attempt = positive_id(member(latest, "run_attempt"));
        const auto [start, end] = verify_jobs(collection(get(jobs_endpoint(run, attempt)), "jobs"), names, sha, branch,
                                              run, attempt);
        const auto artifacts = collection(get(artifacts_endpoint(run)), "artifacts");
        const auto expected = github_artifacts(workflow, run, attempt);
        Json observed = Json::object();
        for (const auto& artifact : artifacts) {
            const std::string name(string_field(artifact, "name"));
            if (!expected.contains(name)) {
                continue;
            }
            const auto id = positive_id(member(artifact, "id"));
            const auto size = positive_id(member(artifact, "size_in_bytes"));
            const auto digest = string_field(artifact, "digest");
            const auto created = github_time(string_field(artifact, "created_at"));
            const auto& origin = member(artifact, "workflow_run");
            require(!observed.contains(name) && artifact_ids.insert(id).second && member(artifact, "expired") == false &&
                    size <= 64 * 1024 * 1024 && digest.starts_with("sha256:") && hex_string(digest.substr(7), 64) &&
                    positive_id(member(origin, "id")) == run && positive_id(member(origin, "repository_id")) == repository_id &&
                    positive_id(member(origin, "head_repository_id")) == repository_id &&
                    member(origin, "head_sha") == sha && member(origin, "head_branch") == branch &&
                    created >= start - std::chrono::minutes(2) && created <= end + std::chrono::minutes(2),
                    "Unverified artifact digest, origin or attempt");
            observed[name] = digest;
            if (check_artifact) {
                check_artifact(artifact);
            }
        }
        require(observed.size() == expected.size(), "Missing exact-attempt redacted artifact with digest");
        selected[workflow] = {{"run_id", run}, {"attempt", attempt}, {"jobs", names.size()}, {"artifact_digests", observed}};
    }
    const auto final_runs = collection(get(endpoint), "workflow_runs");
    for (const auto& [workflow, evidence] : selected.items()) {
        const auto& before = latest_run(runs, workflow, sha, branch, event);
        const auto& after = latest_run(final_runs, workflow, sha, branch, event);
        require(member(after, "id") == evidence.at("run_id") && member(after, "run_attempt") == evidence.at("attempt") &&
                verify_run(after, repository) == positive_id(member(member(before, "repository"), "id")),
                "Workflow run or attempt changed during verification");
    }
    verify_branch(get, sha, branch);
    return {{"schema", 1}, {"source_sha", sha}, {"branch", branch}, {"repository", repository},
            {"github_api_authenticated", true}, {"verified_workflows", selected}, {"all_required_hosted_checks_successful", true},
            {"artifact_digests_verified_from_github_metadata_only", true},
            {"artifact_archive_contents_independently_verified", false}, {"owner_release_approval", false},
            {"merge_authorized", false}, {"production_deployment_authorized", false}};
}
} // namespace beta_test
