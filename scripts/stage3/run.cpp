#include "stage3.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <csignal>
#include <iomanip>
#include <locale>
#include <regex>
#include <set>
#include <sstream>

namespace stage3 {
namespace {

const std::map<std::string, std::string> workflows{
    {"pr", "Stage III public ADCS qualification"},
    {"main", "Stage III public ADCS qualification"},
    {"extended", "Stage III OWNER extended public ADCS stability (Ubuntu 22.04)"},
};

constexpr std::array<std::string_view, 2> report_payloads{"qualification.json", "qualification.md"};

void offline(Suite& suite, const fs::path& build, const fs::path& work, const std::string& parallel) {
    // All command transcripts are private, including configure and build output.
    suite.check("cmake.configure", [&] {
        checked({"cmake", "-S", ".", "-B", build.string(), "-DCMAKE_BUILD_TYPE=Release",
                 "-DBUILD_TESTING=ON", "-DDC24H_REQUIRE_INTEGRATION_TESTS=ON"}, 100s, {}, {}, work / "configure");
    });
    suite.check("cmake.build", [&] {
        checked({"cmake", "--build", build.string(), "--parallel", parallel}, 5400s, {}, {}, work / "build");
    });
    const auto binary = build / "dc24h";
    suite.check("binary.identity", [&](std::string& observed) {
        const auto digest = file_sha256(binary);
        const auto version = command_version({binary.string(), "--version"});
        expect(version != "unavailable", "Hub binary did not return a version");
        expect(checkout_sha() == suite.sha, "Checked-out source identity changed");
        observed = version + "; binary SHA-256 " + digest;
        if (suite.image != "local") {
            const auto directory = suite.output.parent_path() / "binary";
            fs::create_directories(directory);
            fs::copy_file(binary, directory / "dc24h");
            save(directory / "binary.json", {{"source_sha", suite.sha}, {"sha256", digest}, {"version", version},
                 {"image", suite.image}, {"run_id", suite.context.at("run_id")}, {"run_attempt", suite.context.at("run_attempt")}});
        }
    });
    suite.check("ctest.inventory", [&](std::string& observed) {
        const auto listed = Json::parse(checked({"ctest", "--test-dir", build.string(), "--show-only=json-v1"}, 30s));
        std::set<std::string> names;
        for (const auto& test : listed.at("tests")) {
            expect(names.insert(test.at("name").get<std::string>()).second, "CTest inventory contained duplicate cases");
        }
        expect(names.size() >= 250 && names.contains("systemd.sandbox") && names.contains("adc.ncdc") &&
               names.contains("adcs.ncdc"), "Required CTest inventory was incomplete");

        const auto raw = work / "ctest.raw.xml";
        std::vector<std::string> args{"ctest", "--test-dir", build.string(), "--parallel", parallel, "--output-junit", raw.string()};
        if (suite.image == "local") {
            args.insert(args.end(), {"-E", R"(^systemd\.sandbox$)"});
        }
        const auto start = now();
        const auto result = command(std::move(args), 2100s, {}, {}, work / "ctest");
        const auto end = now();
        const auto rows = fs::exists(raw) ? read_junit(raw, true) : std::map<std::string, JunitCase>{};
        for (const auto& [name, _] : rows) {
            expect(names.contains(name), "CTest reported an unexpected case");
        }
        for (const auto& name : names) {
            const auto item = rows.find(name);
            std::string status;
            std::string reason;
            if (item == rows.end()) {
                status = "NOT TESTED";
                reason = "CTest result was absent (check local restrictions and prerequisites)";
            } else if (item->second.failed) {
                status = "FAIL";
                reason = "CTest returned failure";
            } else if (item->second.skipped || item->second.status == "notrun" || item->second.status == "disabled") {
                status = "NOT TESTED";
                reason = "CTest or a required subprocess reported a skip";
            } else if (item->second.status == "run") {
                const auto& time = item->second.time;
                double elapsed = 0;
                if (!time.empty()) {
                    std::istringstream input(time);
                    input.imbue(std::locale::classic());
                    expect(!time.starts_with('+') && (input >> std::noskipws >> elapsed) && input.eof() &&
                           std::isfinite(elapsed) && elapsed >= 0, "Invalid CTest duration");
                }
                std::ostringstream message;
                message << "CTest completed successfully in " << std::fixed << std::setprecision(3) << elapsed << 's';
                status = "PASS";
                reason = message.str();
            } else {
                status = "FAIL";
                reason = "CTest reported an unknown case status";
            }
            suite.record("ctest." + name, status, reason, "Configured CTest regression completes without a failure or skip", start, end);
        }
        expect(result.status == 0 || suite.has_failed_case(), "CTest exited unsuccessfully without actionable per-case results");
        observed = std::to_string(rows.size()) + " results for " + std::to_string(names.size()) +
                   " configured tests; timestamps bracket the CTest invocation";
    });
    suite.check("policy.regressions", [&] {
        checked({"ctest", "--test-dir", build.string(), "--output-on-failure", "--no-tests=error", "-R",
                 R"(^(public\.stage3\.qualification|beta\.baseline|public\.stage4\.boundary)$)"}, 100s,
                {}, {}, work / "policy");
    });
}

void sandbox(Suite& suite, const std::string& outcome, const fs::path& work) {
    suite.check("ubuntu.sudo", [&] {
        if (outcome != "success") {
            throw Blocked("Ubuntu sudo/systemd fixture failed or was not run");
        }
    });
    suite.check("systemd.verify", [&] {
        const auto unit = work / "dc24h.service";
        auto config = read_file("config/dc24h.service.example");
        constexpr std::string_view original = "ExecStart=/usr/local/bin/dc24h ";
        const auto position = config.find(original);
        expect(position != config.npos && config.find(original, position + original.size()) == config.npos,
               "Service example ExecStart was unexpected");
        config.replace(position, original.size(), "ExecStart=/bin/true ");
        write_private_file(unit, config);
        std::vector<std::string> args{"systemd-analyze", "--man=no", "--generators=no", "verify", unit.string()};
        if (suite.image != "local") {
            if (environment("RUNNER_ENVIRONMENT") != "github-hosted") {
                throw Blocked("System-mode unit inspection requires GitHub-hosted Ubuntu");
            }
            args.insert(args.begin(), {"sudo", "-n", "--"});
        }
        const auto log = work / "systemd.log";
        args.front() = tool(args.front());
        require(!args.front().empty(), "Systemd fixture command is unavailable");
        run_command(std::move(args), log, "offline systemd unit verification", 20s);
        expect(read_file(log).find("Failed") == std::string::npos, "systemd-analyze reported failed unit validation");
    });
}

fs::path verified_binary(Suite& suite, const fs::path& directory) {
    const auto binary = directory / "dc24h";
    const auto data = Json::parse(read_file(directory / "binary.json"));
    const auto digest = file_sha256(binary);
    expect(data.at("source_sha") == suite.sha && data.at("image") == suite.image &&
           data.at("run_id") == suite.context.at("run_id") && data.at("run_attempt") == suite.context.at("run_attempt") &&
           data.at("sha256") == digest && fs::is_regular_file(fs::symlink_status(binary)),
           "Downloaded hub binary did not match exact job and SHA-256");
    const auto version = data.at("version").get<std::string>();
    expect(!version.empty() && version.size() <= 220 && std::ranges::all_of(version, [](unsigned char ch) {
        return ch >= 32 && ch < 127;
    }), "Downloaded hub version was invalid");
    fs::permissions(binary, fs::perms::owner_all);
    suite.context.at("tools")["hub"] = version + "; SHA-256 " + digest;
    return fs::absolute(binary);
}

struct Options {
    Options(int argc, char** argv) {
        for (int i = 2; i < argc; i += 2) {
            require(i + 1 < argc && std::string_view(argv[i]).starts_with("--") &&
                    values.emplace(argv[i], argv[i + 1]).second, "Invalid Stage III command options");
        }
    }


    std::string optional(const char* key, std::string backup) {
        const auto found = values.find(key);
        return found == values.end() ? std::move(backup) : take(found);
    }

    std::string required(const char* key) {
        const auto found = values.find(key);
        require(found != values.end() && !found->second.empty(), "Missing Stage III command option");
        return take(found);
    }

    void done() const { require(values.empty(), "Unknown Stage III command option"); }

private:
    std::string take(std::map<std::string, std::string>::iterator found) {
        return std::move(values.extract(found).mapped());
    }

    std::map<std::string, std::string> values;
};

int run(std::string group, Options options) {
    require(cases().contains(group), "Unknown Stage III group");
    const auto sha = options.required("--sha");
    const auto image = options.required("--image");
    const auto output = fs::absolute(options.required("--output"));
    const auto build = fs::absolute(options.optional("--build", "build/stage3"));
    const auto binary = fs::absolute(options.optional("--binary", "build/stage3/dc24h"));
    const auto sudo_result = options.optional("--sudo-result", "unavailable");
    const auto parallel = options.optional("--parallel", "2");
    options.done();
    int jobs = 0;
    const auto parsed = std::from_chars(parallel.data(), parallel.data() + parallel.size(), jobs);
    require(parsed.ec == std::errc{} && parsed.ptr == parallel.data() + parallel.size() && jobs > 0,
            "Expected a positive build and CTest parallelism");
    require(image == "local" || ubuntu_image(image), "Unknown Stage III runner image");

    invalidate_credentials();
    Suite suite(std::move(group), output, sha, image);
    bool failed = false;
    try {
        const TestDirectory work("stage3-private");
        if (suite.group == "extended" || std::ranges::find(public_groups, suite.group) != public_groups.end()) {
            if (!public_authorized(suite.group, image, sha, environment) || hosted_image() != image) {
                throw Blocked("OWNER, runner, ref, approval or exact source SHA guard failed");
            }
            run_public(suite);
        } else if (suite.group == "offline") {
            offline(suite, build, work.path, parallel);
        } else if (suite.group == "sandbox") {
            sandbox(suite, sudo_result, work.path);
        } else {
            run_fixture(suite, image == "local" ? binary : verified_binary(suite, binary), work.path);
        }
    } catch (const std::exception&) {
        failed = true;
    }
    suite.finish(failed);
    std::cout << read_file(output / "summary.log");
    return suite.passed() ? 0 : 1;
}

} // namespace

bool report(std::string_view mode, std::string_view sha, std::string_view run_id,
            std::string_view attempt, const fs::path& input, const fs::path& output) {
    require(hex_string(sha, 40) && checkout_sha() == sha, "Report generator checked out at the wrong SHA");
    const auto numeric = [](std::string_view value) {
        return !value.empty() && value.find_first_not_of("0123456789") == value.npos;
    };
    require(numeric(run_id) && numeric(attempt), "Invalid workflow run identity");
    const auto& workflow = workflows.at(std::string(mode));
    std::vector<std::pair<std::string, std::string>> combinations;
    Json public_scope = Json::object();
    if (mode == "extended") {
        combinations.emplace_back("extended", "ubuntu-22.04");
    } else {
        for (const auto* group : runner_groups) {
            for (const auto* image : images) {
                combinations.emplace_back(group, image);
            }
        }
        for (const auto* group : public_groups) {
            public_scope[group] = "OUT OF SCOPE BY OWNER";
        }
    }
    Json rows = Json::array();
    Json issues = Json::array();
    std::map<std::string, std::string> binary_identity;
    static const std::regex digest_pattern(R"(SHA-256 ([a-f0-9]{64})$)");
    for (const auto& [group, image] : combinations) {
        const auto artifact = "stage3-" + group + "-" + image + "-" + std::string(attempt);
        Json verified;
        try {
            verified = verify_bundle(input / artifact, group, image, sha, run_id, attempt);
        } catch (const std::exception&) {
            issues.push_back(artifact + ": evidence unavailable or invalid");
            const auto time = now();
            for (const auto& [id, description] : cases().at(group)) {
                rows.push_back({{"id", id}, {"category", group}, {"runner_image", image}, {"runner_os", "Linux"},
                    {"workflow", workflow}, {"run_id", run_id}, {"run_attempt", attempt}, {"source_sha", sha},
                    {"started_at", time}, {"ended_at", time}, {"tools", {{"status", "unavailable"}}},
                    {"os_release", "unavailable"}, {"expected", description}, {"result", "BLOCKED"},
                    {"observed", "Evidence unavailable or invalid"}, {"reason", "Missing or invalid case bundle"},
                    {"artifact", "qualification.json"}});
            }
            continue;
        }
        for (const auto& row : verified) {
            rows.push_back(row);
        }
        if (std::ranges::any_of(verified, [&](const auto& row) { return row.at("workflow") != workflow; })) {
            issues.push_back(artifact + ": workflow identity mismatch");
        }
        if (group == "offline") {
            const auto row = std::ranges::find_if(verified, [](const auto& item) { return item.at("id") == "binary.identity"; });
            std::smatch identity;
            if (std::regex_search(row->at("observed").get_ref<const std::string&>(), identity, digest_pattern)) {
                binary_identity.emplace(image, identity[1].str());
            }
        }
        if ((group == "two-client" || group == "stability" || group == "tls-fixtures") &&
            std::ranges::all_of(verified, [](const auto& item) { return item.at("result") == "PASS"; })) {
            const auto expected = binary_identity.find(image);
            const auto& hub = member(verified.front().at("tools"), "hub");
            if (expected == binary_identity.end() || !hub.is_string() ||
                !hub.get_ref<const std::string&>().ends_with("SHA-256 " + expected->second)) {
                issues.push_back(artifact + ": exercised binary does not match offline build evidence");
            }
        }
    }
    const bool success = issues.empty() && std::ranges::all_of(rows, [](const auto& row) { return row.at("result") == "PASS"; });
    std::ostringstream markdown;
    markdown << "# Stage III qualification evidence\n\n**STAGE III — NOT READY FOR FINAL ACCEPTANCE**\n\n"
             << "Candidate source commit `" << sha << "`. [GitHub Actions run](https://github.com/" << repository
             << "/actions/runs/" << run_id << "/attempts/" << attempt << ").\n\n"
             << "Automated bundle gate **" << (success ? "PASS" : "FAIL") << "** for this workflow's scope.\n\n"
             << "## Automated test matrix\n\n| Runner | Category | Check | Result | Observed |\n"
             << "| --- | --- | --- | --- | --- |\n";
    for (const auto& row : rows) {
        auto observed = row.at("observed").get<std::string>();
        std::ranges::replace(observed, '|', '/');
        std::ranges::replace(observed, '\n', ' ');
        markdown << "| " << row.at("runner_image").get<std::string>() << " | " << row.at("category").get<std::string>()
                 << " | " << row.at("id").get<std::string>() << " | " << row.at("result").get<std::string>()
                 << " | " << observed << " |\n";
    }
    markdown << "\n## Unresolved automated checks\n\n";
    for (const auto& issue : issues) {
        markdown << "- " << issue.get<std::string>() << '\n';
    }
    for (const auto& row : rows) {
        if (row.at("result") != "PASS") {
            markdown << "- " << row.at("runner_image").get<std::string>() << " / " << row.at("category").get<std::string>()
                     << " / " << row.at("id").get<std::string>() << " — " << row.at("result").get<std::string>() << '\n';
        }
    }
    if (!public_scope.empty()) {
        markdown << "- Public TLS, exposure, ncdc, and two-client checks are **OUT OF SCOPE BY OWNER** for automatic CI.\n"
                 << "- Earlier extended stability evidence is archival.\n";
    } else if (success) {
        markdown << "All extended automated results passed.\n";
    }
    markdown << "\n## Manual OWNER evidence\n\n| Check | Result |\n| --- | --- |\n";
    Json manual = Json::object();
    for (const auto& [id, description] : manual_cases()) {
        manual[id] = "NOT TESTED";
        markdown << "| " << description << " | NOT TESTED |\n";
    }
    fs::create_directories(output);
    save(output / "qualification.json", {{"source_sha", sha}, {"mode", mode}, {"run_id", run_id}, {"run_attempt", attempt},
         {"statuses", rows}, {"invalid_bundles", issues}, {"manual", manual}, {"public_checks_out_of_scope", public_scope},
         {"result", success ? "PASS" : "FAIL"}});
    write_private_file(output / "qualification.md", markdown.str());
    write_manifest(output, report_payloads);
    return success;
}

} // namespace stage3

int main(int argc, char** argv) {
    using namespace stage3;
    std::signal(SIGPIPE, SIG_IGN);
    try {
        const std::string_view command = argc > 1 ? argv[1] : "";
        if (command == "run" && argc >= 3) {
            // The group is positional, with flag/value pairs following it.
            return run(argv[2], Options(argc - 1, argv + 1));
        }
        if (command == "report") {
            Options options(argc, argv);
            const auto mode = options.required("--mode");
            const auto sha = options.required("--sha");
            const auto run_id = options.required("--run-id");
            const auto attempt = options.required("--attempt");
            const auto input = options.required("--input");
            const auto output = options.required("--output");
            options.done();
            return report(mode, sha, run_id, attempt, input, output) ? 0 : 1;
        }
    } catch (const std::exception&) {
        std::cerr << "Stage III qualification refused. Verify the options, checkout and evidence privately.\n";
        return 1;
    }
    std::cerr << "Usage: stage3_qualification run GROUP --sha SHA --image IMAGE --output DIRECTORY\n"
              << "       stage3_qualification report --mode MODE --sha SHA --run-id ID --attempt N --input DIRECTORY --output DIRECTORY\n";
    return 2;
}
