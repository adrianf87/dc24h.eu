#include "network.hpp"

#include <algorithm>
#include <cstdlib>

using namespace stage3;

namespace {

void guard_checks(const std::string& sha) {
    std::map<std::string, std::string> settings{
        {"GITHUB_ACTIONS", "true"}, {"RUNNER_ENVIRONMENT", "github-hosted"},
        {"GITHUB_REPOSITORY", std::string(repository)}, {"GITHUB_EVENT_NAME", "workflow_dispatch"},
        {"GITHUB_ACTOR", "adrianf87"}, {"GITHUB_TRIGGERING_ACTOR", "adrianf87"}, {"GITHUB_REF", "refs/heads/candidate"},
        {"PRODUCTION_RESTARTS_ACK", "false"}, {"GITHUB_SHA", sha}, {"PREMERGE_CANDIDATE_SHA", sha},
        {"OWNER_CONFIRMATION", "RUN_STAGE3_UBUNTU2204_EXTERNAL_ONLY"}, {"PREMERGE_PHASE", "before"},
    };
    const auto env = [&](const char* key) { return settings.at(key); };
    const auto authorize = [&](std::string_view group = "ncdc", std::string_view image = "ubuntu-22.04") {
        return public_authorized(group, image, sha, env);
    };
    require(authorize() && !authorize("extended") && !authorize("ncdc", "local") &&
            !authorize("ncdc", "ubuntu-24.04") && !authorize("offline"), "Incorrect public group or runner guard");
    for (const auto* key : {"GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "GITHUB_REPOSITORY", "GITHUB_EVENT_NAME",
                            "GITHUB_ACTOR", "GITHUB_TRIGGERING_ACTOR", "GITHUB_REF", "PRODUCTION_RESTARTS_ACK",
                            "GITHUB_SHA", "PREMERGE_CANDIDATE_SHA", "OWNER_CONFIRMATION", "PREMERGE_PHASE"}) {
        const auto initial = settings.at(key);
        settings[key] = "invalid";
        require(!authorize(), "Public check accepted invalid dispatch provenance");
        settings[key] = initial;
    }
    settings["OWNER_CONFIRMATION"] = "RUN_STAGE3_PUBLIC_EXTENDED_STABILITY";
    settings["PREMERGE_PHASE"] = "none";
    require(authorize("extended") && !authorize(), "Extended approval leaked into snapshots");
    settings["PREMERGE_PHASE"] = "after";
    require(!authorize("extended"), "Extended run accepted a snapshot phase");
}

void frame_checks() {
    const auto id = new_identity();
    const auto clean = "BINF ABCD NISynthetic ID" + id.cid;
    require(is_guest(clean, "Synthetic", id.cid) && !is_guest(clean + " PD" + id.pid, "Synthetic") &&
            !is_guest(clean + " CT4", "Synthetic") && !is_guest(clean, "Wrong") &&
            !is_guest("BINF 0000 NISynthetic", "Synthetic"), "Guest identity or privacy verification failed");
    require(attributed("BMSG ABCD marker", "BMSG", "marker", "BMSG ABCD marker") &&
            !attributed("BMSG ABCD marker2", "BMSG", "marker", "BMSG ABCD marker"), "Incorrect synthetic marker matching");
    rejects([] { attributed("BMSG QRST marker", "BMSG", "marker", "BMSG ABCD marker"); }, "incorrect attribution");
    require(keyprint("abc") == "XJ4BNP4PAHH6UQKBIDPF3LRCEOYAGYNDSYLXVHFUCD7WD4QACWWQ",
            "Incorrect SHA-256 certificate keyprint encoding");
}

void evidence_checks(const fs::path& tool_path, const fs::path& root, const std::string& sha) {
    const auto bundles = root / "bundles";
    const auto bundle = bundles / "stage3-extended-ubuntu-22.04-1";
    setenv("GITHUB_WORKFLOW", "Stage III OWNER extended public ADCS stability (Ubuntu 22.04)", 1);
    setenv("GITHUB_RUN_ID", "45", 1);
    setenv("GITHUB_RUN_ATTEMPT", "1", 1);
    Suite extended("extended", bundle, sha, "ubuntu-22.04");
    for (const auto& [id, _] : cases().at("extended")) {
        extended.check(id, [](std::string& observed) { observed = "Verified <synthetic> & bounded"; });
    }
    extended.finish(false);
    require(extended.passed() && verify_bundle(bundle, "extended", "ubuntu-22.04", sha, "45", "1").size() == 2,
            "Valid exact-run evidence failed verification");
    rejects([&] { verify_bundle(bundle, "extended", "ubuntu-22.04", sha, "45", "2"); }, "identity mismatch");
    const auto run_report = [&](const char* mode, const fs::path& output) {
        return command({tool_path.string(), "report", "--mode", mode, "--sha", sha, "--run-id", "45",
                        "--attempt", "1", "--input", bundles.string(), "--output", output.string()}, 10s).status;
    };
    require(run_report("extended", root / "extended-report") == 0, "CLI rejected valid extended evidence");
    const auto pr = root / "pr-report";
    require(run_report("pr", pr) != 0, "PR accepted an incomplete Ubuntu matrix");
    const auto matrix = Json::parse(read_file(pr / "qualification.json"));
    require(matrix.at("public_checks_out_of_scope").size() == 4 && matrix.at("result") == "FAIL" &&
            matrix.at("invalid_bundles").size() == 15, "PR evidence scope or missing artifacts lost");
    constexpr std::array<std::string_view, 3> payloads{"junit.xml", "results.json", "summary.log"};
    const auto junit = read_file(bundle / "junit.xml");
    auto invalid_junit = junit;
    constexpr std::string_view test_case = "<testcase ";
    const auto pos = invalid_junit.find(test_case);
    require(pos != invalid_junit.npos, "Expected a generated JUnit case");
    invalid_junit.insert(pos + test_case.size(), "status=\"disabled\" ");
    write_private_file(bundle / "junit.xml", invalid_junit);
    write_manifest(bundle, payloads);
    rejects([&] { verify_bundle(bundle, "extended", "ubuntu-22.04", sha, "45", "1"); }, "JUnit case status attribute");
    write_private_file(bundle / "junit.xml", junit);
    write_manifest(bundle, payloads);

    write_private_file(bundle / "summary.log", "incorrect");
    rejects([&] { verify_bundle(bundle, "extended", "ubuntu-22.04", sha, "45", "1"); }, "manifest mismatch");
    write_manifest(bundle, payloads);
    rejects([&] { verify_bundle(bundle, "extended", "ubuntu-22.04", sha, "45", "1"); }, "file disagreement");

    Suite failed("sandbox", root / "failed", sha, "ubuntu-22.04");
    rejects([&] {
        failed.check("ubuntu.sudo", [] { throw std::runtime_error("private sample"); });
    }, "private sample");
    failed.finish(true);
    const auto rows = verify_bundle(failed.output, "sandbox", "ubuntu-22.04", sha, "45", "1");
    require(rows.front().at("result") == "FAIL" && rows.back().at("result") == "BLOCKED" &&
            read_file(failed.output / "summary.log").find("private sample") == std::string::npos,
            "Suite failure did not redact details and block dependent cases");

    const auto ctest = root / "raw.xml";
    write_private_file(ctest, R"(<testsuite><testcase name="clean" status="run" time="0.5"/>
      <testcase name="nested-skip" status="run"><system-out>raw skipped=2</system-out></testcase>
      <testcase name="error"><error message="private"/></testcase></testsuite>)");
    const auto read = read_junit(ctest, true);
    require(!read.at("clean").skipped && read.at("nested-skip").skipped && read.at("error").failed,
            "CTest summary lost skip or failure state");
    write_private_file(ctest, R"(<!DOCTYPE testsuite><testsuite/>)");
    rejects([&] { read_junit(ctest, true); }, "Invalid JUnit");
}

} // namespace

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Expected Stage III CLI");
        const auto cli = fs::absolute(argv[1]);
        const TestDirectory work("stage3-qualification-test");
        const auto previous = fs::current_path();
        fs::current_path(work.path);
        try {
            checked({"git", "init", "-q"});
            checked({"git", "-c", "user.name=Stage III fixture", "-c", "user.email=ci@example.invalid",
                     "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "Stage III fixture"});
            const auto sha = checkout_sha();
            guard_checks(sha);
            frame_checks();
            evidence_checks(cli, work.path, sha);
        } catch (...) {
            fs::current_path(previous);
            throw;
        }
        fs::current_path(previous);
    });
}
