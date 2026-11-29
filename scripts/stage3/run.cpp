#include "evidence.hpp"
#include "fixtures.hpp"

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <regex>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

namespace stage3 {
namespace {
struct Args {
    std::string action, group, sha, image, mode, run_id, attempt, sudo_result = "unavailable";
    fs::path output, input, binary = "build/stage3/dc24h", build = "build/stage3";
    int parallel = 2;
};

class TempDir {
public:
    explicit TempDir(std::string prefix) {
        std::string name = fs::temp_directory_path().string() + "/" + prefix + "XXXXXX";
        std::vector<char> chars(name.begin(), name.end());
        chars.push_back('\0');
        char* result = mkdtemp(chars.data());
        if (!result) throw std::runtime_error("Could not create private workspace");
        path = result;
    }
    ~TempDir() { std::error_code error; fs::remove_all(path, error); }
    fs::path path;
};

void scrub_credentials() {
    std::vector<std::string> drop;
    for (char** pos = ::environ; pos && *pos; ++pos) {
        std::string key(*pos, std::string(*pos).find('='));
        std::string upper = key;
        std::transform(upper.begin(), upper.end(), upper.begin(), [](unsigned char c) { return std::toupper(c); });
        if (upper.find("TOKEN") != std::string::npos || upper.find("PASSWORD") != std::string::npos ||
            upper.find("SECRET") != std::string::npos || upper.find("SSH_AUTH_SOCK") != std::string::npos)
            drop.push_back(key);
    }
    for (const auto& key : drop) unsetenv(key.c_str());
}

std::string passed(const Process& result, const std::string& error) {
    if (result.status) throw Mismatch(error);
    return result.output;
}

void offline(Suite& suite, const Args& args, const fs::path& private_work) {
    suite.check("cmake.configure", [&] {
        passed(execute({"cmake", "-S", ".", "-B", args.build.string(), "-DCMAKE_BUILD_TYPE=Release",
                        "-DBUILD_TESTING=ON", "-DDC24H_REQUIRE_INTEGRATION_TESTS=ON"}, 100), "CMake configuration failed");
        return "";
    });
    suite.check("cmake.build", [&] {
        passed(execute({"cmake", "--build", args.build.string(), "--parallel", std::to_string(args.parallel)}, 5400),
               "CMake build failed");
        return "";
    });
    suite.check("binary.identity", [&] {
        fs::path binary = args.build / "dc24h";
        const auto sha = digest(binary);
        const auto version = command_version({binary.string(), "--version"});
        require(version != "unavailable", "Hub binary did not return a version");
        require(checkout_sha() == suite.source_sha(), "Checked-out source identity changed");
        if (args.image != "local") {
            const fs::path target = suite.output().parent_path() / "binary";
            fs::create_directories(target);
            write_file(target / "binary.json", Json({{"source_sha", suite.source_sha()}, {"sha256", sha},
                {"version", version}, {"image", suite.image()}, {"run_id", suite.context()["run_id"]},
                {"run_attempt", suite.context()["run_attempt"]}}).dump() + "\n");
            fs::copy_file(binary, target / "dc24h", fs::copy_options::overwrite_existing);
        }
        return version + "; binary SHA-256 " + sha;
    });
    suite.check("ctest.inventory", [&] {
        auto listed = Json::parse(passed(execute({"ctest", "--test-dir", args.build.string(), "--show-only=json-v1"}),
                                        "CTest inventory unavailable"));
        std::set<std::string> names;
        for (const auto& test : listed.at("tests")) names.insert(test.at("name").get<std::string>());
        require(names.size() >= 250 && names.count("systemd.sandbox") && names.count("adc.ncdc") &&
                names.count("adcs.ncdc"), "Required CTest inventory was incomplete");
        fs::path xml_path = private_work / "ctest.raw.xml";
        std::string start = now();
        std::vector<std::string> command = {"ctest", "--test-dir", args.build.string(),
            "--parallel", std::to_string(args.parallel), "--output-junit", xml_path.string()};
        if (args.image == "local") { command.push_back("-E"); command.push_back("^systemd\\.sandbox$"); }
        Process test_result = execute(command, 2100);
        std::string end = now();
        struct Result { std::string status; double time; bool failed; bool skipped; };
        std::map<std::string, Result> observed;
        if (fs::exists(xml_path)) {
            std::string xml = read_file(xml_path);
            std::regex test_case("<testcase\\s+([^>]+)>");
            std::regex attr("([a-zA-Z-]+)=\"([^\"]*)\"");
            for (auto it = std::sregex_iterator(xml.begin(), xml.end(), test_case); it != std::sregex_iterator(); ++it) {
                std::map<std::string, std::string> attributes;
                std::string tag = (*it)[1];
                size_t contents_at = size_t(it->position() + it->length());
                size_t close_at = xml.find("</testcase>", contents_at);
                // CTest may use either a self-closing testcase or a paired element.
                const bool self_closing = !tag.empty() && tag.back() == '/';
                std::string body = self_closing ? "" : close_at != std::string::npos ?
                                   xml.substr(contents_at, close_at - contents_at) : "";
                for (auto attribute = std::sregex_iterator(tag.begin(), tag.end(), attr); attribute != std::sregex_iterator(); ++attribute)
                    attributes[(*attribute)[1]] = (*attribute)[2];
                std::string name = attributes["name"];
                require(names.count(name) && !observed.count(name), "CTest reported unexpected or duplicate case");
                bool failure = body.find("<failure") != std::string::npos || body.find("<error") != std::string::npos;
                bool skipped = body.find("<skipped") != std::string::npos || attributes["status"] == "notrun" ||
                               attributes["status"] == "disabled" ||
                               std::regex_search(body, std::regex("\\bskipped=[1-9][0-9]*\\b"));
                double elapsed = attributes.count("time") ? std::stod(attributes["time"]) : 0;
                observed[name] = {attributes["status"], elapsed, failure, skipped};
            }
        }
        for (const auto& name : names) {
            std::string status = "NOT TESTED", reason = "CTest result was absent (check local restrictions and prerequisites)";
            if (observed.count(name)) {
                const auto& test = observed[name];
                if (test.failed) { status = "FAIL"; reason = "CTest returned failure"; }
                else if (test.skipped) reason = "CTest or a required subprocess reported a skip";
                else if (test.status == "run") {
                    status = "PASS";
                    char elapsed[64];
                    std::snprintf(elapsed, sizeof(elapsed), "CTest completed successfully in %.3fs", test.time);
                    reason = elapsed;
                } else { status = "FAIL"; reason = "CTest reported unknown case status"; }
            }
            suite.record("ctest." + name, status, reason, "Configured CTest regression completes without a failure or skip", start, end);
        }
        bool any_failure = std::any_of(suite.records().begin(), suite.records().end(), [](const Json& row) {
            return row.at("result") == "FAIL";
        });
        require(test_result.status == 0 || any_failure, "CTest exited unsuccessfully without per-case results");
        return std::to_string(observed.size()) + " results for " + std::to_string(names.size()) +
               " configured tests; timestamps bracket the CTest invocation";
    });
    suite.check("policy.regressions", [] {
        Process regressions = execute({"python3", "-m", "unittest", "discover", "-s", "scripts",
                                       "-p", "test_public_stage3*.py"}, 100);
        if (regressions.status) {
            // Test names are source-controlled identifiers; raw traceback,
            // paths, terminal output and private values never enter evidence.
            std::smatch failure;
            if (std::regex_search(regressions.output, failure,
                                  std::regex(R"((?:FAIL|ERROR): (test_[A-Za-z0-9_]{1,80}) \()")))
                throw Mismatch("Stage III regression failed: " + failure[1].str());
            throw Mismatch("Stage III protocol/workflow/evidence regressions failed");
        }
        return "";
    });
}

void sandbox(Suite& suite, const Args& args) {
    suite.check("ubuntu.sudo", [&] {
        if (args.sudo_result != "success") throw Blocked("Ubuntu sudo/systemd fixture failed or was not run");
        return "";
    });
    suite.check("systemd.verify", [&] {
        TempDir temp("stage3-unit-");
        std::string unit = read_file("config/dc24h.service.example");
        std::string marker = "ExecStart=/usr/local/bin/dc24h ";
        auto location = unit.find(marker);
        require(location != std::string::npos && unit.find(marker, location + 1) == std::string::npos,
                "Service example ExecStart was unexpected");
        unit.replace(location, marker.size(), "ExecStart=/bin/true ");
        fs::path file = temp.path / "dc24h.service";
        write_file(file, unit);
        std::vector<std::string> cmd = {"systemd-analyze", "--man=no", "--generators=no", "verify", file.string()};
        if (args.image != "local") {
            if (environment("RUNNER_ENVIRONMENT") != "github-hosted")
                throw Blocked("System-mode unit inspection requires GitHub-hosted Ubuntu");
            cmd.insert(cmd.begin(), {"sudo", "-n", "--"});
        }
        Process result = execute(cmd, 20);
        require(result.status == 0 && result.output.find("Failed") == std::string::npos,
                "systemd-analyze reported failed unit validation");
        return "";
    });
}

std::string verified_binary(Suite& suite, const fs::path& folder) {
    fs::path binary = folder / "dc24h";
    Json manifest = Json::parse(read_file(folder / "binary.json"));
    require(manifest.at("source_sha") == suite.source_sha() && manifest.at("image") == suite.image() &&
            manifest.at("run_id") == suite.context()["run_id"] &&
            manifest.at("run_attempt") == suite.context()["run_attempt"] &&
            digest(binary) == manifest.at("sha256"), "Downloaded hub binary did not match exact job and SHA-256");
    chmod(binary.c_str(), 0700);
    suite.tools()["hub"] = manifest.at("version").get<std::string>() + "; SHA-256 " + manifest.at("sha256").get<std::string>();
    return fs::absolute(binary).string();
}

void public_guard(const std::string& group) {
    auto env = [](const char* name) { return environment(name); };
    if (env("GITHUB_ACTIONS") != "true" || env("RUNNER_ENVIRONMENT") != "github-hosted" ||
        env("GITHUB_REPOSITORY") != "adrianf87/dc24h.eu")
        throw Blocked("Public qualification requires GitHub-hosted Ubuntu 22.04");
    if (env("GITHUB_EVENT_NAME") != "workflow_dispatch")
        throw Blocked("Public qualification requires an explicit OWNER dispatch");
    const auto sha = checkout_sha();
    if (group != "extended") {
        const bool approved = env("GITHUB_REPOSITORY") == "adrianf87/dc24h.eu" &&
            env("GITHUB_ACTOR") == "adrianf87" && env("GITHUB_TRIGGERING_ACTOR") == "adrianf87" &&
            std::regex_match(env("GITHUB_REF"), std::regex("refs/heads/.+")) &&
            env("OWNER_CONFIRMATION") == "RUN_STAGE3_UBUNTU2204_EXTERNAL_ONLY" &&
            env("PRODUCTION_RESTARTS_ACK") == "false" &&
            std::set<std::string>{"none", "before", "after"}.count(env("PREMERGE_PHASE")) &&
            std::regex_match(env("PREMERGE_CANDIDATE_SHA"), std::regex("[0-9a-f]{40}")) &&
            env("PREMERGE_CANDIDATE_SHA") == env("GITHUB_SHA") && sha == env("GITHUB_SHA");
        if (!approved) throw Blocked("OWNER external snapshot guard failed");
    } else if (!(env("GITHUB_ACTOR") == "adrianf87" && env("GITHUB_TRIGGERING_ACTOR") == "adrianf87" &&
                 std::regex_match(env("GITHUB_REF"), std::regex("refs/heads/.+")) &&
                 env("OWNER_CONFIRMATION") == "RUN_STAGE3_PUBLIC_EXTENDED_STABILITY" &&
                 env("PRODUCTION_RESTARTS_ACK") == "false" && env("PREMERGE_PHASE") == "none" &&
                 sha == env("PREMERGE_CANDIDATE_SHA") && sha == env("GITHUB_SHA")))
        throw Blocked("OWNER, ref, confirmation token or exact source SHA guard failed");
}

int run_group(const Args& args) {
    scrub_credentials();
    Suite suite(args.group, args.output, args.sha, args.image);
    try {
        TempDir temporary("stage3-private-");
        const auto public_groups = groups("public");
        if (std::find(public_groups.begin(), public_groups.end(), args.group) != public_groups.end() || args.group == "extended") {
            public_guard(args.group);
            if (args.group == "tls-public") public_checks::public_tls(suite);
            else if (args.group == "exposure") public_checks::exposure(suite);
            else if (args.group == "ncdc") public_checks::ncdc(suite);
            else if (args.group == "two-client-public") public_checks::two_clients(suite);
            else public_checks::extended(suite);
        } else if (args.group == "offline") offline(suite, args, temporary.path);
        else if (args.group == "sandbox") sandbox(suite, args);
        else {
            const std::string binary = args.image == "local" ? fs::absolute(args.binary).string() : verified_binary(suite, args.binary);
            if (args.group == "two-client") fixtures::two_clients(suite, binary, temporary.path);
            else if (args.group == "tls-fixtures") fixtures::tls_fixtures(suite, binary, temporary.path);
            else if (args.group == "stability") fixtures::stability(suite, binary, temporary.path);
        }
    } catch (const std::exception&) {
        // Never log untrusted process output, network payloads, local paths, or credentials.
    }
    suite.finish();
    std::cout << read_file(suite.output() / "summary.log");
    return suite.passed() ? 0 : 1;
}

int report(const Args& args) {
    if (checkout_sha() != args.sha) throw std::invalid_argument("Report generator checked out at wrong source SHA");
    std::vector<std::pair<std::string, std::string>> modes;
    Json out_of_scope = Json::object();
    if (args.mode == "extended") modes.emplace_back("extended", "ubuntu-22.04");
    else {
        for (const auto& group : groups("runner")) for (const auto& image : groups("os")) modes.emplace_back(group, image);
        for (const auto& group : groups("public")) out_of_scope[group] = "OUT OF SCOPE BY OWNER";
    }
    Json rows = Json::array(), invalid = Json::array(), binary_identity = Json::object();
    const std::string workflow = args.mode == "extended" ? "Stage III OWNER extended public ADCS stability" :
                                 "Stage III public ADCS qualification";
    Json definitions = load_cases();
    for (const auto& [group, image] : modes) {
        std::string artifact = "stage3-" + group + "-" + image + "-" + args.attempt;
        Json verified;
        try { verified = verify_bundle(args.input / artifact, group, image, args.sha, args.run_id, args.attempt); }
        catch (const std::exception&) {
            invalid.push_back(artifact + ": evidence unavailable or invalid (VerificationError)");
            for (auto it = definitions["cases"][group].begin(); it != definitions["cases"][group].end(); ++it) {
                const std::string clock = now();
                rows.push_back({{"id", it.key()}, {"category", group}, {"runner_image", image},
                    {"runner_os", "Linux"}, {"workflow", workflow}, {"run_id", args.run_id},
                    {"run_attempt", args.attempt}, {"source_sha", args.sha}, {"started_at", clock},
                    {"ended_at", clock}, {"tools", {{"status", "unavailable"}}}, {"os_release", "unavailable"},
                    {"expected", it.value()}, {"result", "BLOCKED"}, {"observed", "Evidence unavailable or invalid"},
                    {"reason", "Missing or invalid case bundle"}, {"artifact", "qualification.json"}});
            }
            continue;
        }
        for (const auto& row : verified) rows.push_back(row);
        for (const auto& row : verified) if (row.at("workflow") != workflow) {
            invalid.push_back(artifact + ": workflow identity mismatch"); break;
        }
        if (group == "offline") {
            for (const auto& row : verified) if (row["id"] == "binary.identity") {
                const std::string observation = row.at("observed");
                std::smatch sha;
                if (std::regex_search(observation, sha, std::regex("SHA-256 ([a-f0-9]{64})"))) binary_identity[image] = sha[1].str();
            }
        }
        bool all_pass = std::all_of(verified.begin(), verified.end(), [](const Json& row) { return row["result"] == "PASS"; });
        if ((group == "two-client" || group == "stability" || group == "tls-fixtures") && all_pass) {
            const std::string observed_binary = verified.at(0)["tools"].value("hub", "");
            if (!binary_identity.contains(image) || observed_binary.size() < 72 ||
                observed_binary.substr(observed_binary.size() - 64) != binary_identity[image])
                invalid.push_back(artifact + ": exercised binary does not match offline build evidence");
        }
    }
    Json unresolved = Json::array();
    for (const auto& row : rows) if (row["result"] != "PASS") unresolved.push_back(row);
    fs::create_directories(args.output);
    std::string url = "https://github.com/adrianf87/dc24h.eu/actions/runs/" + args.run_id + "/attempts/" + args.attempt;
    const bool fail = !unresolved.empty() || !invalid.empty();
    std::string markdown = "# Stage III qualification evidence\n\n**STAGE III — NOT READY FOR FINAL ACCEPTANCE**\n\n";
    markdown += "Candidate source commit `" + args.sha + "`. [GitHub Actions run](" + url + ").\n\n";
    markdown += "Automated bundle gate **" + std::string(fail ? "FAIL" : "PASS") + "** for this workflow's scope.\n\n";
    markdown += "## Automated test matrix\n\n| Runner | Category | Check | Result | Observed |\n| --- | --- | --- | --- | --- |\n";
    for (const auto& row : rows) {
        std::string observed = row.at("observed");
        std::replace(observed.begin(), observed.end(), '|', '/');
        std::replace(observed.begin(), observed.end(), '\n', ' ');
        markdown += "| " + row.at("runner_image").get<std::string>() + " | " + row.at("category").get<std::string>() +
            " | " + row.at("id").get<std::string>() + " | " + row.at("result").get<std::string>() + " | " + observed + " |\n";
    }
    markdown += "\n## Unresolved automated checks\n\n";
    for (const auto& item : invalid) markdown += "- " + item.get<std::string>() + "\n";
    for (const auto& row : unresolved) markdown += "- " + row.at("runner_image").get<std::string>() + " / " +
        row.at("category").get<std::string>() + " / " + row.at("id").get<std::string>() + " — " +
        row.at("result").get<std::string>() + "\n";
    if (!out_of_scope.empty()) {
        markdown += "- Public TLS, exposure, ncdc, and two-client checks are **OUT OF SCOPE BY OWNER** for automatic CI.\n";
        markdown += "- Earlier extended stability evidence is archival.\n";
    }
    if (!fail && args.mode == "extended") markdown += "All extended automated results passed.\n";
    markdown += "\n## Manual OWNER evidence\n\n| Check | Result |\n| --- | --- |\n";
    Json manual = Json::object();
    for (auto it = definitions["manual"].begin(); it != definitions["manual"].end(); ++it) {
        markdown += "| " + it.value().get<std::string>() + " | NOT TESTED |\n";
        manual[it.key()] = "NOT TESTED";
    }
    write_file(args.output / "qualification.md", markdown);
    write_file(args.output / "qualification.json", Json({{"source_sha", args.sha}, {"mode", args.mode},
        {"run_id", args.run_id}, {"run_attempt", args.attempt}, {"statuses", rows}, {"invalid_bundles", invalid},
        {"manual", manual}, {"public_checks_out_of_scope", out_of_scope}, {"result", fail ? "FAIL" : "PASS"}}).dump(2) + "\n");
    write_manifest(args.output, {"qualification.md", "qualification.json"});
    return fail ? 1 : 0;
}

Args parse(int argc, char** argv) {
    if (argc < 3) throw std::invalid_argument("Usage: stage3 run GROUP | report --mode MODE (see README.md)");
    Args args;
    args.action = argv[1];
    int start = 2;
    if (args.action == "run") { args.group = argv[2]; start = 3; }
    else if (args.action != "report") throw std::invalid_argument("Unknown action");
    for (int i = start; i < argc; ++i) {
        const std::string name = argv[i];
        if (i + 1 >= argc) throw std::invalid_argument("Expected value for " + name);
        const std::string value = argv[++i];
        if (name == "--sha") args.sha = value;
        else if (name == "--image") args.image = value;
        else if (name == "--output") args.output = value;
        else if (name == "--build") args.build = value;
        else if (name == "--binary") args.binary = value;
        else if (name == "--parallel") args.parallel = std::stoi(value);
        else if (name == "--sudo-result") args.sudo_result = value;
        else if (name == "--mode") args.mode = value;
        else if (name == "--run-id") args.run_id = value;
        else if (name == "--attempt") args.attempt = value;
        else if (name == "--input") args.input = value;
        else throw std::invalid_argument("Unknown argument " + name);
    }
    if (!std::regex_match(args.sha, std::regex("[0-9a-f]{40}"))) throw std::invalid_argument("--sha requires a 40-character commit SHA");
    if (args.output.empty()) throw std::invalid_argument("--output is required");
    if (args.action == "run") {
        if (!load_cases()["cases"].contains(args.group)) throw std::invalid_argument("Unknown group");
        std::vector<std::string> images = groups("os"); images.push_back("local");
        if (std::find(images.begin(), images.end(), args.image) == images.end()) throw std::invalid_argument("Unknown runner image");
        if (args.parallel < 1 || args.parallel > 256) throw std::invalid_argument("--parallel out of range");
    } else if (args.run_id.empty() || args.attempt.empty() || args.input.empty() ||
               !std::set<std::string>{"pr", "main", "extended"}.count(args.mode))
        throw std::invalid_argument("Missing or invalid report arguments");
    return args;
}
}

} // namespace stage3

int main(int argc, char** argv) {
    try {
        if (argc == 8 && std::string(argv[1]) == "verify") {
            // Read-only evidence verifier, useful for offline tamper regressions.
            stage3::verify_bundle(argv[7], argv[2], argv[3], argv[4], argv[5], argv[6]);
            return 0;
        }
        stage3::Args args = stage3::parse(argc, argv);
        return args.action == "run" ? stage3::run_group(args) : stage3::report(args);
    } catch (const std::exception& error) {
        std::cerr << "Stage III: validation or execution failed (" << typeid(error).name() << ")\n";
        return 2;
    }
}
