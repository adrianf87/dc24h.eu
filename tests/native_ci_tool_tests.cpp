// C++20 black-box checks for migrated, redacted CI tools.
// Exercise the C++ CI tools with synthetic, isolated inputs; no network,
// root permissions, production data, or CMake build is required.
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
namespace fs = std::filesystem;
fs::path root;
fs::path tool_binary;
constexpr auto sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

void require(bool truth, std::string_view message) {
    if (!truth) throw std::runtime_error(std::string(message));
}
void has(std::string_view text, std::string_view needle, std::string_view where) {
    require(text.find(needle) != std::string_view::npos,
            std::string(where) + ": missing " + std::string(needle));
}
void lacks(std::string_view text, std::string_view needle, std::string_view where) {
    require(text.find(needle) == std::string_view::npos,
            std::string(where) + ": leaked " + std::string(needle));
}
std::string read(const fs::path& file) {
    std::ifstream stream(file, std::ios::binary);
    require(static_cast<bool>(stream), "Missing test output: " + file.string());
    return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}
void write(const fs::path& file, std::string_view data) {
    fs::create_directories(file.parent_path());
    std::ofstream stream(file, std::ios::binary | std::ios::trunc);
    require(static_cast<bool>(stream), "Cannot create synthetic test input");
    stream.write(data.data(), static_cast<std::streamsize>(data.size()));
    require(static_cast<bool>(stream), "Cannot write synthetic test input");
}
std::string replaced(std::string data, std::string_view old, std::string_view next) {
    const auto index = data.find(old);
    require(index != std::string::npos, "Synthetic test marker not found");
    data.replace(index, old.size(), next);
    return data;
}

struct Scratch {
    fs::path path;
    Scratch() {
        auto pattern = (fs::temp_directory_path() / "dc24h-native-ci-XXXXXX").string();
        auto* created = ::mkdtemp(pattern.data());
        require(created != nullptr, "Cannot allocate disposable test directory");
        path = created;
    }
    Scratch(const Scratch&) = delete;
    Scratch& operator=(const Scratch&) = delete;
    ~Scratch() {
        std::error_code error;
        if (!path.empty()) fs::remove_all(path, error);
    }
};

struct Process {
    int exit_code = -1;
    std::string out;
    std::string err;
};

Process execute(const std::vector<std::string>& args, const fs::path& directory) {
    const auto output = directory / "command.out";
    const auto error = directory / "command.err";
    const pid_t child = ::fork();
    require(child >= 0, "fork failed");
    if (child == 0) {
        const int out = ::open(output.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        const int err = ::open(error.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (out < 0 || err < 0 || ::dup2(out, STDOUT_FILENO) < 0 ||
            ::dup2(err, STDERR_FILENO) < 0) _exit(127);
        ::close(out);
        ::close(err);
        std::vector<char*> command;
        for (const auto& arg : args) command.push_back(const_cast<char*>(arg.c_str()));
        command.push_back(nullptr);
        ::execvp(command[0], command.data());
        _exit(127);
    }
    int status = 0;
    pid_t waited = 0;
    do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    require(waited == child, "waitpid failed");
    return {WIFEXITED(status) ? WEXITSTATUS(status) : -1, read(output), read(error)};
}

Process native(const Scratch& scratch, const std::vector<std::string>& options) {
    std::vector<std::string> args{tool_binary.string()};
    args.insert(args.end(), options.begin(), options.end());
    return execute(args, scratch.path);
}
void code(const Process& result, int expected, std::string_view context) {
    require(result.exit_code == expected,
            std::string(context) + ": unexpected tool exit " + std::to_string(result.exit_code) +
            " (" + result.err.substr(0, 250) + ")");
}
void rejected(const Process& result, std::string_view context) {
    require(result.exit_code != 0 && result.exit_code != 127,
            std::string(context) + ": invalid input not rejected (or tool unavailable)");
}

Process junit(const Scratch& work, const fs::path& input, std::string_view filename) {
    return native(work,
        {"--junit", input.string(), "--output", (work.path / filename).string(),
         "--suite", "cpp-ubuntu-24.04-Debug", "--sha", sha});
}

// Four former ci_junit_summary_tests.py cases.
void junit_missing_report_fails_closed() {
    Scratch work;
    const auto p = junit(work, work.path / "missing.xml", "status.json");
    code(p, 1, "missing JUnit");
    const auto result = read(work.path / "status.json");
    has(result, R"~("state": "not-run")~", "missing JUnit summary");
    has(result, R"~("tests": 0)~", "missing JUnit summary");
}
void junit_does_not_leak_failure_output() {
    Scratch work;
    write(work.path / "ctest.xml", "<testsuite tests=\"2\"><testcase name=\"ok\" />"
        "<testcase name=\"bad\"><failure message=\"secret-cookie=abc\">"
        "private response</failure></testcase></testsuite>");
    const auto p = junit(work, work.path / "ctest.xml", "status.json");
    code(p, 1, "failing JUnit");
    const auto result = read(work.path / "status.json");
    for (const auto& field : {R"~("state": "failed")~", R"~("tests": 2)~",
                              R"~("failures": 1)~", R"~("skipped": 0)~"})
        has(result, field, "redacted JUnit");
    for (const auto secret : {"secret-cookie", "private response", "name=bad"}) {
        lacks(result, secret, "JUnit artifact");
        lacks(p.out, secret, "JUnit stdout");
    }
}
void junit_empty_and_malformed_rejected() {
    Scratch work;
    int attempt = 0;
    for (const auto invalid : {"<testsuite />", "<notjunit />", "<testsuite",
                               "<testsuite><testcase name='unescaped&name'/></testsuite>",
                               "<testsuite><testcase></testsuite>"}) {
        write(work.path / "invalid.xml", invalid);
        const auto filename = "invalid-" + std::to_string(attempt++) + ".json";
        const auto p = junit(work, work.path / "invalid.xml", filename);
        rejected(p, "invalid JUnit XML");
        require(!fs::exists(work.path / filename), "Malformed JUnit emitted a success artifact");
    }
}
void junit_skipped_case_fails_gate() {
    Scratch work;
    write(work.path / "skipped.xml", "<testsuite tests=\"2\"><testcase name=\"ok\" />"
        "<testcase name=\"disabled\"><skipped /></testcase></testsuite>");
    const auto p = junit(work, work.path / "skipped.xml", "status.json");
    code(p, 1, "skipped JUnit case");
    const auto report = read(work.path / "status.json");
    has(report, R"~("state": "failed")~", "skipped JUnit");
    has(report, R"~("skipped": 1)~", "skipped JUnit");
    lacks(p.out, "disabled", "CI stdout");
}

Process timing(const Scratch& work, const fs::path& ctest, const fs::path& browser,
               std::string_view os, std::string_view commit, std::string_view filename) {
    return native(work,
        {"--ctest", ctest.string(), "--browser", browser.string(), "--os", std::string(os),
         "--sha", std::string(commit), "--output", (work.path / filename).string()});
}

// Four former ci_timing_summary_tests.py cases.
void timing_grouped_and_redacted() {
    Scratch work;
    write(work.path / "ctest.xml", "<testsuite><testcase name=\"database.process\" time=\"0.1\" />"
        "<testcase name=\"api.private-account-secret\" time=\"0.4\">"
        "<failure message=\"cookie=private\">private-token</failure>"
        "</testcase></testsuite>");
    write(work.path / "browser.xml", "<testsuites><testsuite><testcase name=\"user@example.test\" "
        "time=\"0.2\" /></testsuite></testsuites>");
    const auto p = timing(work, work.path / "ctest.xml", work.path / "browser.xml",
                          "ubuntu-24.04", sha, "timings.json");
    code(p, 1, "failing CTest timing");
    const auto report = read(work.path / "timings.json");
    has(report, R"~("p95_test_ms": 100.0)~", "database p95");
    has(report, R"~("p99_test_ms": 200.0)~", "browser p99");
    has(report, R"~("capacity_claim": false)~", "timings not capacity evidence");
    has(report, R"~("state": "failed")~", "CTest timing failure");
    for (const auto secret : {"private-account-secret", "private-token", "cookie=private",
                              "user@example.test"}) lacks(report, secret, "redacted timing report");
}
void timing_missing_or_broken_reports_fail() {
    Scratch work;
    const auto missing = timing(work, work.path / "absent.xml", work.path / "absent.xml",
                                "ubuntu-24.04", sha, "missing.json");
    code(missing, 1, "missing timings");
    has(read(work.path / "missing.json"), R"~("state": "not-run")~", "missing timings");
    int attempt = 0;
    for (const auto invalid : {"<testsuite />", "<testsuite><testcase name='x'/></testsuite>",
                               "<testsuite><testcase time='NaN'/></testsuite>"}) {
        write(work.path / "broken.xml", invalid);
        const auto name = "invalid-" + std::to_string(attempt++) + ".json";
        const auto p = timing(work, work.path / "broken.xml", work.path / "broken.xml",
                              "ubuntu-24.04", sha, name);
        rejected(p, "broken timings");
        require(!fs::exists(work.path / name), "Broken timing input generated an artifact");
    }
}
void timing_known_ubuntu_and_exact_sha_only() {
    Scratch work;
    for (const auto& [os, commit] : std::vector<std::pair<std::string, std::string>>{
             {"debian-13", sha}, {"ubuntu-24.04", "unknown"},
         }) {
        const auto p = timing(work, work.path / "none", work.path / "none",
                              os, commit, "refused.json");
        rejected(p, "invalid timing provenance");
        require(!fs::exists(work.path / "refused.json"), "Wrong source/OS generated timings");
    }
}
void timing_skipped_cases_block_success() {
    Scratch work;
    write(work.path / "skipped.xml", "<testsuite><testcase name=\"api.process\" time=\"0.1\">"
        "<skipped /></testcase></testsuite>");
    const auto p = timing(work, work.path / "skipped.xml", work.path / "skipped.xml",
                          "ubuntu-24.04", sha, "timings.json");
    code(p, 1, "skipped timing case");
    const auto report = read(work.path / "timings.json");
    has(report, R"~("state": "failed")~", "skipped timing");
    has(report, R"~("skipped": 1)~", "skipped timing");
}

std::string sarif(std::string_view severity = {}, std::string_view level = "warning") {
    std::string properties;
    if (!severity.empty()) properties = "\"security-severity\":" + std::string(severity);
    return R"~({"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL","rules":[{"id":"x","properties":{)~"
           + properties + R"~(}}]}},"results":[{"ruleId":"x","level":")~"
           + std::string(level) + R"~("}]}]})~";
}
Process codeql(const Scratch& work, const std::vector<std::pair<std::string, std::string>>& files) {
    for (const auto& [name, content] : files) write(work.path / name, content);
    return native(work, {"--input", work.path.string()});
}

// Seven remaining beta07_codeql_sarif_gate_tests.py cases.
void codeql_clean_bilingual_scan() {
    Scratch work;
    const auto p = codeql(work, {{"cpp.sarif", sarif()}, {"javascript-typescript.sarif", sarif()}});
    code(p, 0, "clean CodeQL");
    has(p.out, R"~("findings_total": 2)~", "CodeQL result count");
    has(p.out, R"~("languages": ["cpp", "javascript-typescript"])~", "CodeQL languages");
}
void codeql_javascript_filename_is_typescript() {
    Scratch work;
    const auto p = codeql(work, {{"cpp.sarif", sarif()}, {"javascript.sarif", sarif()}});
    code(p, 0, "CodeQL javascript analyzer alias");
    has(p.out, R"~("languages": ["cpp", "javascript-typescript"])~", "CodeQL TS alias");
}
void codeql_unrecognized_analyzer_fails() {
    Scratch work;
    const auto p = codeql(work, {{"cpp.sarif", sarif()}, {"untrusted.sarif", sarif()}});
    rejected(p, "unrecognized CodeQL analyzer");
    has(p.err, "Incomplete", "CodeQL unknown language");
}
void codeql_high_security_rejected() {
    Scratch work;
    const auto p = codeql(work, {{"cpp.sarif", sarif(R"~("8.1")~")},
                                 {"javascript-typescript.sarif", sarif()}});
    rejected(p, "high severity CodeQL");
    has(p.err, "high_security=1", "CodeQL high severity");
}
void codeql_error_rejected() {
    Scratch work;
    const auto p = codeql(work, {{"cpp.sarif", sarif()},
                                 {"javascript-typescript.sarif", sarif({}, "error")}});
    rejected(p, "CodeQL error");
    has(p.err, "errors=1", "CodeQL errors");
}
void codeql_missing_language_rejected() {
    Scratch work;
    const auto p = codeql(work, {{"cpp.sarif", sarif()}});
    rejected(p, "missing CodeQL language");
    has(p.err, "Incomplete", "CodeQL missing language");
}
void codeql_invalid_severity_rejected() {
    for (const auto invalid : {R"~("nan")~", R"~("inf")~", R"~("unknown")~",
                               R"~("-1")~", R"~("11")~", "true", "11", "-1"}) {
        Scratch work;
        const auto p = codeql(work, {{"cpp.sarif", sarif(invalid)},
                                     {"javascript-typescript.sarif", sarif()}});
        rejected(p, "invalid CodeQL severity");
        has(p.err, "Invalid CodeQL security severity", "CodeQL severity guard");
    }
}

std::string perf_policy() {
    std::string profiles;
    for (const auto name : {"adc", "adcs", "webadmin", "api"}) {
        if (!profiles.empty()) profiles += ',';
        profiles += std::string("\"") + name +
            R"~(":{"max_p95_ms":100,"max_p99_ms":200,"max_error_rate":0,"min_success_rps":1})~";
    }
    return R"~({"schema":1,"approved_before_utc":"2026-11-22T12:00:00Z",)~"
           R"~("max_cpu_percent":80,"max_rss_kib":200000,"max_mariadb_threads":50,)~"
           R"~("max_mariadb_errors":0,"profiles":{)~" + profiles + "}}";
}
std::string perf_evidence() {
    std::string profiles;
    for (const auto name : {"adc", "adcs", "webadmin", "api"}) {
        if (!profiles.empty()) profiles += ',';
        profiles += std::string("\"") + name +
            R"~(":{"schema":1,"profile":")~" + name +
            R"~(","target":"127.0.0.1 only","capacity_claim":false,)~"
            R"~("requests":10,"success":10,"failure":0,"elapsed_seconds":3,)~"
            R"~("error_rate":0,"successful_requests_per_second":3.333,)~"
            R"~("p50_ms":10,"p95_ms":20,"p99_ms":30})~";
    }
    return R"~({"schema":1,"measurement_started_utc":"2026-11-23T12:00:00Z",)~"
           R"~("target":{"os":"Debian","release":"13","cpu":"Intel Xeon D-1521",)~"
           R"~("logical_threads":8,"memory_mib":31997,"isolated":true,"systemd":true,)~"
           R"~("commit_sha":")~" + std::string(sha) + R"~("},)~"
           R"~("resources":{"cpu_peak_percent":50,"rss_peak_kib":100000,)~"
           R"~("mariadb_peak_threads":8,"mariadb_errors":0},"profiles":{)~" + profiles + "}}";
}

std::string change_profile(std::string evidence, std::string_view name,
                           std::string_view old, std::string_view next) {
    const auto begin = evidence.find("\"profiles\":{");
    const auto field = evidence.find(std::string("\"") + std::string(name) + "\":{", begin);
    require(begin != std::string::npos && field != std::string::npos,
            "Missing synthetic performance profile");
    const auto end = evidence.find('}', field);
    auto item = evidence.substr(field, end - field + 1);
    item = replaced(std::move(item), old, next);
    evidence.replace(field, end - field + 1, item);
    return evidence;
}
std::string erase_profile(std::string evidence, std::string_view name) {
    const auto begin = evidence.find("\"profiles\":{");
    const auto field = evidence.find(std::string("\"") + std::string(name) + "\":{", begin);
    require(begin != std::string::npos && field != std::string::npos,
            "Missing synthetic performance profile");
    auto end = evidence.find('}', field) + 1;
    if (end < evidence.size() && evidence[end] == ',') {
        ++end;
        evidence.erase(field, end - field);
    } else if (field > 0 && evidence[field - 1] == ',') {
        evidence.erase(field - 1, end - field + 1);
    } else {
        evidence.erase(field, end - field);
    }
    return evidence;
}
Process perf(const Scratch& work, std::string_view policy, std::string_view evidence) {
    write(work.path / "policy.json", policy);
    write(work.path / "evidence.json", evidence);
    return native(work,
        {"--policy", (work.path / "policy.json").string(),
         "--evidence", (work.path / "evidence.json").string()});
}

// Five former stage1_perf_gate_tests.py cases.
void perf_thresholds_no_release_or_capacity() {
    Scratch work;
    const auto p = perf(work, perf_policy(), perf_evidence());
    code(p, 0, "valid isolated perf evidence");
    for (const auto field : {R"~("numerical_thresholds_met": true)~",
                             R"~("capacity_claim": false)~", R"~("release_approved": false)~"})
        has(p.out, field, "performance result");
}
void perf_breach_reports_without_capacity_approval() {
    Scratch work;
    auto evidence = change_profile(perf_evidence(), "api", "\"p99_ms\":30", "\"p99_ms\":300");
    evidence = replaced(std::move(evidence), "\"mariadb_errors\":0", "\"mariadb_errors\":2");
    const auto p = perf(work, perf_policy(), evidence);
    code(p, 1, "breached performance thresholds");
    has(p.out, R"~("numerical_thresholds_met": false)~", "breached thresholds");
    has(p.out, R"~("failed_checks": ["api", "mariadb_errors"])~", "breach list");
    has(p.out, R"~("capacity_claim": false)~", "breached capacity claim");
}
void perf_missing_metrics_or_profiles_refused() {
    std::vector<std::string> broken{
        erase_profile(perf_evidence(), "api"),
        erase_profile(perf_evidence(), "adcs"),
        replaced(perf_evidence(), "\"cpu_peak_percent\":50,", ""),
        change_profile(perf_evidence(), "adc", "\"requests\":10", "\"requests\":0"),
    };
    for (const auto& evidence : broken) {
        Scratch work;
        rejected(perf(work, perf_policy(), evidence), "missing perf metric or profile");
    }
}
void perf_wrong_hardware_or_backdated_policy_refused() {
    {
        Scratch work;
        rejected(perf(work, perf_policy(),
            replaced(perf_evidence(), "\"cpu\":\"Intel Xeon D-1521\"", "\"cpu\":\"AMD EPYC\"")),
            "foreign performance hardware");
    }
    {
        Scratch work;
        rejected(perf(work, replaced(perf_policy(), "2026-11-22T12:00:00Z", "2026-11-23T12:00:00Z"),
                      perf_evidence()), "backdated performance policy");
    }
}
void perf_throughput_and_window_forgery_refused() {
    const std::vector<std::pair<std::string, std::string>> changes{
        {"\"successful_requests_per_second\":3.333", "\"successful_requests_per_second\":1000"},
        {"\"elapsed_seconds\":3", "\"elapsed_seconds\":0"},
        {"\"success\":10,\"failure\":0", "\"success\":0,\"failure\":10"},
        {"\"success\":10,\"failure\":0", "\"success\":-1,\"failure\":11"},
    };
    for (const auto& [from, to] : changes) {
        Scratch work;
        const auto evidence = change_profile(perf_evidence(), "adc", from, to);
        rejected(perf(work, perf_policy(), evidence), "invented performance throughput/window");
    }
}

// Two CLI regressions for the new redacted Stage V exporter.
void stage5_redacts_case_names_and_output() {
    Scratch work;
    const auto junit = work.path / "native.xml";
    write(junit, "<testsuite><testcase name='api.process' time='0.1'/>"
        "<testcase name='private.0123456789abcdef0123456789abcdef' time='0.2'>"
        "<system-out>private-browser-cookie</system-out></testcase></testsuite>");
    const auto output = work.path / "report";
    const auto p = native(work, {"--sha", sha, "--output", output.string(),
                                "--junit", "native=" + junit.string(), "--check", "node=success"});
    code(p, 0, "valid Stage V evidence");
    const auto result = read(output / "qualification.json");
    const auto xml = read(output / "qualification.xml");
    const auto log = read(output / "qualification.log");
    has(result, R"("PASS": 3)", "successful redacted summary");
    has(xml, "case 2", "sanitized JUnit testcase name");
    for (const auto& text : {result, xml, log}) {
        lacks(text, "private-browser-cookie", "private Stage V transcript");
        lacks(text, "0123456789abcdef", "private Stage V testcase identity");
    }
}
void stage5_missing_or_skipped_never_green() {
    Scratch work;
    const auto output = work.path / "report";
    const auto p = native(work, {"--sha", sha, "--output", output.string(),
                                "--junit", "native=" + (work.path / "missing.xml").string(),
                                "--check", "node=skipped"});
    code(p, 1, "missing/skipped Stage V evidence");
    const auto result = read(output / "qualification.json");
    has(result, R"("NOT TESTED": 1)", "missing JUnit is not tested");
    has(result, R"("SKIP": 1)", "skipped node check");
}
void stage5_unittest_skip_transcript_is_not_passed() {
    Scratch work;
    const auto junit = work.path / "unittest.xml";
    write(junit, "<testsuite><testcase name='browser.synthetic'>"
        "<system-out><![CDATA[one test completed\nOK (skipped=1)\n]]></system-out>"
        "</testcase></testsuite>");
    const auto output = work.path / "report";
    const auto p = native(work, {"--sha", sha, "--output", output.string(),
                                "--junit", "browser=" + junit.string()});
    code(p, 1, "skipped unittest captured by CTest");
    has(read(output / "qualification.json"), R"("SKIP": 1)",
        "unittest transcript skip must not be green");
}

struct ScopedOwnerEnvironment {
    std::vector<std::pair<std::string, std::optional<std::string>>> saved;
    ScopedOwnerEnvironment() {
        for (const auto& [key, value] : std::map<std::string, std::string>{
                {"GITHUB_EVENT_NAME", "workflow_dispatch"},
                {"GITHUB_REPOSITORY", "adrianf87/dc24h.eu"},
                {"GITHUB_ACTOR", "adrianf87"},
                {"GITHUB_TRIGGERING_ACTOR", "adrianf87"},
                {"GITHUB_REF", "refs/heads/candidate"},
                {"RUNNER_ENVIRONMENT", "github-hosted"},
                {"OWNER_CONFIRMATION", "RUN_STAGE3_UBUNTU2204_EXTERNAL_ONLY"},
                {"PRODUCTION_RESTARTS_ACK", "false"},
                {"PREMERGE_PHASE", "before"},
                {"PREMERGE_CANDIDATE_SHA", std::string(sha)},
                {"GITHUB_SHA", std::string(sha)}}) {
            const char* previous = std::getenv(key.c_str());
            saved.push_back({key, previous == nullptr ? std::nullopt :
                                 std::optional<std::string>(previous)});
            require(::setenv(key.c_str(), value.c_str(), 1) == 0,
                    "Could not set synthetic OWNER guard variable");
        }
    }
    ~ScopedOwnerEnvironment() {
        for (const auto& [key, value] : saved) {
            if (value) ::setenv(key.c_str(), value->c_str(), 1);
            else ::unsetenv(key.c_str());
        }
    }
};

void premerge_exact_owner_context() {
    ScopedOwnerEnvironment env;
    Scratch work;
    const auto p = native(work, {});
    code(p, 0, "exact OWNER external guard");
    has(p.out, "STAGE3_PREMERGE_EXTERNAL_GUARD_PASS phase=before", "OWNER context");
}
void premerge_wrong_owner_or_runner_fail_closed() {
    ScopedOwnerEnvironment env;
    Scratch work;
    for (const auto& [key, value] : std::map<std::string, std::string>{
            {"GITHUB_ACTOR", "unapproved"}, {"RUNNER_ENVIRONMENT", "self-hosted"},
            {"GITHUB_SHA", std::string(40, 'b')}, {"PREMERGE_PHASE", "full"}}) {
        const auto original = std::getenv(key.c_str());
        require(original != nullptr, "Missing synthetic guard value");
        const std::string restore = original;
        require(::setenv(key.c_str(), value.c_str(), 1) == 0, "Cannot mutate guard");
        rejected(native(work, {}), "unapproved OWNER context");
        ::setenv(key.c_str(), restore.c_str(), 1);
    }
}

struct Test {
    std::string_view group;
    std::string_view name;
    void (*run)();
};

constexpr Test tests[] = {
    {"junit", "missing-report", junit_missing_report_fails_closed},
    {"junit", "redacted-failure", junit_does_not_leak_failure_output},
    {"junit", "malformed-report", junit_empty_and_malformed_rejected},
    {"junit", "skipped-fails-gate", junit_skipped_case_fails_gate},
    {"timing", "grouped-and-redacted", timing_grouped_and_redacted},
    {"timing", "missing-and-broken", timing_missing_or_broken_reports_fail},
    {"timing", "ubuntu-and-exact-sha", timing_known_ubuntu_and_exact_sha_only},
    {"timing", "skipped-fails", timing_skipped_cases_block_success},
    {"codeql", "bilingual-scan", codeql_clean_bilingual_scan},
    {"codeql", "javascript-typescript-alias", codeql_javascript_filename_is_typescript},
    {"codeql", "unknown-analyzer", codeql_unrecognized_analyzer_fails},
    {"codeql", "high-security-rejected", codeql_high_security_rejected},
    {"codeql", "error-rejected", codeql_error_rejected},
    {"codeql", "missing-language", codeql_missing_language_rejected},
    {"codeql", "invalid-severity", codeql_invalid_severity_rejected},
    {"perf", "no-capacity-approval", perf_thresholds_no_release_or_capacity},
    {"perf", "breach-reported", perf_breach_reports_without_capacity_approval},
    {"perf", "missing-metrics", perf_missing_metrics_or_profiles_refused},
    {"perf", "hardware-and-time", perf_wrong_hardware_or_backdated_policy_refused},
    {"perf", "throughput-window-forgery", perf_throughput_and_window_forgery_refused},
    {"stage5", "redacted-output", stage5_redacts_case_names_and_output},
    {"stage5", "missing-or-skipped", stage5_missing_or_skipped_never_green},
    {"stage5", "unittest-skip", stage5_unittest_skip_transcript_is_not_passed},
    {"premerge", "owner-context", premerge_exact_owner_context},
    {"premerge", "reject-context", premerge_wrong_owner_or_runner_fail_closed},
};
static_assert(std::size(tests) == 25);
} // namespace

int main(int argc, char** argv) {
    if (argc != 4) {
        std::cerr << "Usage: native_ci_tool_tests SOURCE_ROOT [junit|timing|codeql|perf|stage5|premerge] TOOL_BINARY\n";
        return 2;
    }
    root = fs::absolute(argv[1]);
    if (!fs::is_directory(root)) return 2;
    const std::string_view group = argv[2];
    tool_binary = fs::absolute(argv[3]);
    if (!fs::is_regular_file(tool_binary) || (group != "junit" && group != "timing" &&
        group != "codeql" && group != "perf" && group != "stage5" &&
        group != "premerge")) return 2;
    std::size_t passed = 0, failed = 0;
    for (const auto& item : tests) {
        if (group != "all" && item.group != group) continue;
        try {
            item.run();
            std::cout << "PASS " << item.group << '.' << item.name << '\n';
            ++passed;
        } catch (const std::exception& error) {
            std::cerr << "FAIL " << item.group << '.' << item.name << ": " << error.what() << '\n';
            ++failed;
        }
    }
    std::cout << "Native CI tool cases: " << passed << " passed, " << failed << " failed\n";
    return failed ? 1 : 0;
}
