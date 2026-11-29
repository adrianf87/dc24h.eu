// Native C++20 assertions over disposable fixtures and actual CI validation APIs.
// All test expectations and negative scenarios live here. The Python bridge
// constructs only inputs and invokes existing production validators.
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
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
constexpr std::string_view SHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

void check(bool condition, std::string_view why) {
    if (!condition) throw std::runtime_error(std::string(why));
}
void contains(std::string_view data, std::string_view part, std::string_view why) {
    check(data.find(part) != std::string_view::npos,
          std::string(why) + ": missing " + std::string(part));
}
void excludes(std::string_view data, std::string_view part, std::string_view why) {
    check(data.find(part) == std::string_view::npos,
          std::string(why) + ": exposed " + std::string(part));
}
std::string js(std::string_view value) {
    std::string result = "\"";
    for (char ch : value) {
        if (ch == '\\' || ch == '"') result += '\\';
        if (ch == '\n') { result += "\\n"; continue; }
        if (ch == '\r') { result += "\\r"; continue; }
        result += ch;
    }
    return result + '"';
}
std::string patch(const std::vector<std::string_view>& path, std::string_view value) {
    std::string output = R"({"path":[)";
    for (auto item : path) {
        if (!output.ends_with('[')) output += ',';
        output += js(item);
    }
    return output + R"(],"value":)" + std::string(value) + '}';
}
std::string remove(const std::vector<std::string_view>& path) {
    auto result = patch(path, "null");
    result.pop_back();
    return result + R"(,"remove":true})";
}
using Fields = std::vector<std::pair<std::string, std::string>>;

struct Temporary {
    fs::path path;
    Temporary() {
        auto pattern = (fs::temp_directory_path() / "dc24h-native-policy-XXXXXX").string();
        const auto value = ::mkdtemp(pattern.data());
        check(value != nullptr, "mkdtemp failed");
        path = value;
    }
    ~Temporary() {
        std::error_code ignored;
        if (!path.empty()) fs::remove_all(path, ignored);
    }
    Temporary(const Temporary&) = delete;
    Temporary& operator=(const Temporary&) = delete;
};

std::string run(std::string_view group, const std::vector<std::string>& updates = {},
                const Fields& fields = {}) {
    Temporary work;
    const auto input = work.path / "input.json";
    const auto output = work.path / "output.json";
    std::string query = R"({"mode":)" + js(group) + R"(,"updates":[)";
    for (const auto& update : updates) {
        if (!query.ends_with('[')) query += ',';
        query += update;
    }
    query += ']';
    for (const auto& [name, value] : fields) query += ',' + js(name) + ':' + value;
    query += '}';
    {
        std::ofstream stream(input, std::ios::binary);
        check(bool(stream), "cannot create query");
        stream << query;
        check(bool(stream), "cannot write query");
    }
    const pid_t child = ::fork();
    check(child >= 0, "cannot start offline validation");
    if (child == 0) {
        const int fd = ::open(output.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0 || ::dup2(fd, STDOUT_FILENO) < 0) _exit(127);
        ::close(fd);
        const auto bridge = (root / "tests/native_policy_fixture_bridge.py").string();
        ::execlp("python3", "python3", bridge.c_str(), root.c_str(),
                 input.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }
    int status = 0;
    pid_t waited;
    do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    check(waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "fixture adapter execution failed");
    std::ifstream stream(output, std::ios::binary);
    check(bool(stream), "no fixture result");
    return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}

void allowed(std::string_view result) {
    if (result.find(R"("ok": true)") == std::string_view::npos)
        throw std::runtime_error("expected accepted case; got: " + std::string(result.substr(0, 500)));
}
void rejected(std::string_view result, std::string_view reason = "") {
    if (result.find(R"("ok": false)") == std::string_view::npos ||
        (!reason.empty() && result.find(reason) == std::string_view::npos))
        throw std::runtime_error("unexpected rejection result; got: " +
                                 std::string(result.substr(0, 500)));
}

// First migration batch: 20 source methods across five offline validation suites.
void endurance_pinned_stage1_measurements() {
    for (const auto image : {"ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"}) {
        const auto out = run("endurance", {}, {{"os", js(image)}});
        allowed(out);
        contains(out, R"("ci_regression_gate_passed": true)", "three pinned runner images");
        contains(out, R"("production_capacity_claim": false)", "no capacity claim");
        contains(out, R"("baseline_sha": )", "reference SHA");
    }
}
void endurance_incomplete_failed_overbudget() {
    rejected(run("endurance", {patch({"adc", "0", "failure"}, "1")}), "failed or incomplete");
    auto out = run("endurance", {patch({"adcs", "1", "target_rss_after_kib"}, "90000")},
                   {{"os", js("ubuntu-24.04")}});
    allowed(out); contains(out, R"("ci_regression_gate_passed": false)", "RSS budget");
    out = run("endurance", {patch({"adc", "1", "p99_ms"}, "5000"),
                             patch({"adc", "1", "max_ms"}, "5000")},
              {{"os", js("ubuntu-26.04")}});
    allowed(out); contains(out, R"("ci_regression_gate_passed": false)", "latency budget");
    rejected(run("endurance", {patch({"adcs", "1", "successful_requests_per_second"}, "0")}),
             "Inconsistent endurance");
    rejected(run("endurance", {remove({"adc", "2"})}), "Incomplete endurance");
}
void endurance_fabricated_throughput_and_cpu() {
    for (const auto& change : {patch({"adc", "0", "successful_requests_per_second"}, "1000"),
                               patch({"adc", "0", "elapsed_seconds"}, "0"),
                               patch({"adc", "0", "target_cpu_mean_percent_one_core"}, "null"),
                               patch({"adc", "0", "target_rss_before_kib"}, "0"),
                               patch({"adc", "0", "schema"}, "true"),
                               patch({"adc", "0", "max_ms"}, "1")})
        rejected(run("endurance", {change}));
}
void endurance_rss_every_window() {
    const auto out = run("endurance", {patch({"adc", "1", "target_rss_before_kib"}, "8000"),
                                       patch({"adc", "1", "target_rss_after_kib"}, "42000")},
                         {{"os", js("ubuntu-24.04")}});
    allowed(out);
    contains(out, R"("ci_regression_gate_passed": false)", "per-window RSS growth");
}
void endurance_reference_provenance_cannot_be_fabricated() {
    rejected(run("endurance", {}, {{"reference", "true"},
                                    {"reference_updates", '[' + patch({"workflow_run"}, "45283779225") + ']'}}),
             "provenance");
    rejected(run("endurance", {}, {{"reference", "true"}, {"os", js("ubuntu-24.04")},
         {"reference_updates", '[' + patch({"profiles", "ubuntu-24.04", "adc", "rps"},
                                           js("invalid-nan")) + ']'}}), "Stage I reference");
}
void endurance_release_requires_real_sha() {
    for (const auto& invalid : {std::string("null"), js(""), js(std::string(40, '0')),
                                js(std::string(39, 'a')), js(std::string(40, 'A')),
                                js("unknown")})
        rejected(run("endurance", {}, {{"source_sha", invalid}}), "source commit SHA");
    const auto out = run("endurance", {}, {{"source_sha", js(SHA)}});
    allowed(out); contains(out, std::string(SHA), "accepted source SHA");
}
void budget_full_actor_requires_expiration() {
    const auto out = run("budget");
    allowed(out); contains(out, R"("delay": 21.5)", "full bucket delay");
    contains(out, R"("actor_count": 4)", "budget not reset");
}
void budget_free_or_expired() {
    auto out = run("budget", {}, {{"actor_count", "3"}});
    allowed(out); contains(out, R"("delay": 0)", "free actor slot");
    out = run("budget", {}, {{"started", "39999"}});
    allowed(out); contains(out, R"("delay": 0)", "expired bucket");
}
void budget_global_is_respected() {
    const auto out = run("budget", {}, {{"actor_count", "3"}, {"global_count", "12"}});
    allowed(out); contains(out, R"("delay": 21.5)", "global actor budget");
}
void budget_missing_or_unknown_key() {
    rejected(run("budget", {}, {{"token", js(std::string(64, 'c'))}}), "continuity missing");
    rejected(run("budget", {remove({"buckets", "1"})}), "continuity missing");
}
void budget_invalid_future_window() {
    rejected(run("budget", {}, {{"actor_count", "-1"}}), "Invalid restored");
    rejected(run("budget", {}, {{"started", "100001"}}), "Invalid restored");
}
void npm_moderate_verified_redacted() {
    const auto out = run("npm");
    allowed(out); contains(out, R"("moderate": 1)", "moderate-only summary");
    contains(out, R"("raw_advisories_exported": false)", "no raw advisory export");
    excludes(out, "private-do-not-log", "private package name");
}
void npm_high_critical_wrong_head_network() {
    for (const auto level : {"high", "critical"}) {
        rejected(run("npm", {patch({"metadata", "vulnerabilities", "moderate"}, "0"),
                              patch({"metadata", "vulnerabilities", level}, "1"),
                              patch({"vulnerabilities", "synthetic-pkg", "severity"}, js(level))}));
    }
    rejected(run("npm", {}, {{"checked", js(std::string(40, 'b'))}}));
    rejected(run("npm", {}, {{"os", js("ubuntu-24.04")}}));
    rejected(run("npm", {}, {{"exit", "1"}}));
}
void npm_missing_catalog_partial_output() {
    for (const auto& change : {patch({"error"}, R"({"code":"ENOAUDIT"})"),
                               patch({"metadata", "vulnerabilities", "total"}, "0"),
                               patch({"vulnerabilities"}, "{}"),
                               patch({"vulnerabilities", "synthetic-pkg", "severity"}, js("high")),
                               patch({"vulnerabilities", "synthetic-pkg", "severity"}, js("unknown")),
                               patch({"auditReportVersion"}, "1"), remove({"metadata"})})
        rejected(run("npm", {change}));
}
void fuzz_two_profiles_no_production_claim() {
    for (const auto image : {"ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"}) {
        const auto out = run("fuzz", {}, {{"os", js(image)}});
        allowed(out); contains(out, js(image), "matched image");
        contains(out, R"("required_runs": 2048)", "bounded fuzz budget");
        contains(out, R"("independent_production_security_certification": false)",
                 "no production security certification");
    }
}
void fuzz_wrong_head_partial_unbounded() {
    for (const auto& damage : {remove({"adc_fragments"}),
            patch({"adc_fragments", "source_sha"}, js(std::string(40, 'b'))),
            patch({"adc_fragments", "os_image"}, js("ubuntu-24.04")),
            patch({"adc_fragments", "os_image"}, js("debian-13")),
            patch({"adc_fragments", "fuzzer_profile"}, js("adc_parser")),
            patch({"adc_fragments", "observed_runs"}, "1023"),
            patch({"adc_parser", "sanitizer_findings"}, "1"),
            patch({"adc_parser", "elapsed_seconds"}, js("invalid-nan")),
            patch({"adc_parser", "bounded_diagnostic_bytes"}, "0"),
            patch({"adc_parser", "raw_traces_uploaded"}, "true")})
        rejected(run("fuzz", {damage}));
}
void supply_exact_source_lock_inventory() {
    const auto out = run("supply");
    allowed(out); contains(out, R"("production_release_approved": false)", "no release approval");
    contains(out, R"("sbom_components": [)", "SBOM components");
    contains(out, R"("pinned_actions": [)", "pinned actions");
    excludes(out, "password", "credentials redaction");
    excludes(out, "registry.npmjs.org", "registry URLs");
}
void supply_wrong_head_unpinned_yml() {
    rejected(run("supply", {}, {{"sha", js(std::string(40, 'b'))}}));
    rejected(run("supply", {}, {{"os", js("Debian")}}));
    rejected(run("supply", {}, {{"variant", js("unpinned-yml")}}), "Unpinned");
}
void supply_missing_integrity() {
    rejected(run("supply", {}, {{"variant", js("missing-integrity")}}),
             "Missing authenticated npm");
}
void supply_yaml_and_root_lock_drift() {
    rejected(run("supply", {}, {{"variant", js("unpinned-yaml")}}), "Unpinned");
    rejected(run("supply", {}, {{"variant", js("root-version-drift")}}), "Inconsistent npm");
}

// Beta 0.8 Stage II: four cases from synthetic offline evidence.
void stage2_positive_no_physical_or_production() {
    const auto out = run("stage2");
    allowed(out);
    contains(out, R"("ci_regression_gate_passed": true)", "verified CI regression");
    for (const auto key : {"physical_authenticator_tested",
                           "offline_catalog_authenticity_proven", "production_recovery_claim"})
        contains(out, js(key) + ": false", "no hardware or production assertion");
}
void stage2_wrong_head_restore_or_auth() {
    for (const auto& change : {patch({"restored", "source_sha"}, js(std::string(40, 'b'))),
                               patch({"restored", "real_browser_webauthn_exercised"}, "false"),
                               patch({"restored", "revoked_passkey_persisted_after_restart"}, "null"),
                               patch({"auth", "ci_regression_gate_passed"}, "false"),
                               patch({"auth", "source_sha"}, js(std::string(40, 'b'))),
                               patch({"restored", "production_recovery_claim"}, "true")})
        rejected(run("stage2", {change}));
}
void stage2_missing_duplicate_failed_browser() {
    for (auto kind : {"missing", "duplicate", "skipped", "failure", "nan"})
        rejected(run("stage2", {}, {{"xml", R"({"kind":)" + js(kind) + '}'}}));
}
void stage2_bad_sha_image() {
    rejected(run("stage2", {}, {{"sha", js(std::string(39, 'b'))}}));
    rejected(run("stage2", {}, {{"os", js("debian-13")}}));
}

// Beta 0.7 external client: six distinct evidence safety cases.
void client_real_process_matrix_no_untested_claim() {
    const auto out = run("client");
    allowed(out);
    contains(out, R"("result": "passed")", "ncdc matrix");
    contains(out, R"("git_checkout_head_verified": true)", "head match");
    for (auto capability : {"adc_capability_negotiation", "adcs_capability_negotiation",
                            "adc_ctm_tls_peer", "adcs_ctm_tls_peer", "adc_rcm_tls_peer",
                            "adcs_rcm_tls_peer", "adcs_ctm", "adc_adcs_registered_password"})
        contains(out, js(capability), "required client capability");
    contains(out, R"("DC++": "untested")", "no DC++ claim");
    contains(out, R"("AirDC++": "untested")", "no AirDC++ claim");
}
void client_missing_failed_or_skipped_case() {
    rejected(run("client", {remove({"states", "adc.ncdc"})}), "incomplete");
    for (auto value : {"failed", "skipped"})
        rejected(run("client", {patch({"states", "adc.ncdc"}, js(value))}), "incomplete");
}
void client_invalid_sha_or_unverified_digest() {
    rejected(run("client", {}, {{"sha", js("foo")}}), "source SHA");
    for (const auto& wrong : {js(std::string(40, '2')), js(""), js("not-a-sha")})
        rejected(run("client", {}, {{"checked", wrong}}), "source SHA");
    rejected(run("client", {patch({"package", "package_sha256"}, js("unverified"))}), "digest");
    rejected(run("client", {patch({"package", "executable_sha256"}, js(""))}), "digest");
    rejected(run("client", {patch({"package", "version"}, js("0.0.0"))}), "identity");
}
void client_exact_hosted_runner_only() {
    allowed(run("client", {}, {{"action", js("host")}}));
    for (const auto& change : {
             patch({"RUNNER_ENVIRONMENT"}, js("self-hosted")),
             patch({"GITHUB_ACTIONS"}, js("false")),
             patch({"RUNNER_OS"}, js("Windows"))})
        rejected(run("client", {change}, {{"action", js("host")}}), "GitHub-hosted Ubuntu");
    rejected(run("client", {}, {{"action", js("host")}, {"version", js("22.04")}}),
             "GitHub-hosted Ubuntu");
    rejected(run("client", {}, {{"action", js("host")}, {"os", js("ubuntu-20.04")},
                                {"version", js("20.04")}}), "GitHub-hosted Ubuntu");
}
void client_junit_skips_fail_duplicates() {
    const auto out = run("client", {}, {{"action", js("junit")},
                                         {"xml", R"({"kind":"skipped"})"}});
    allowed(out);
    contains(out, R"("adc.ncdc": "passed")", "completed ncdc");
    contains(out, R"("adcs.ncdc": "failed")", "skipped is failed");
    rejected(run("client", {}, {{"action", js("junit")},
                                 {"xml", R"({"kind":"duplicate"})"}}), "Duplicate");
}
void client_unrun_invalid_junit() {
    for (const auto& attrs : {"status=\"notrun\" time=\"0\"", "time=\"nan\"",
                              "time=\"inf\"", "time=\"-1\"", "time=\"invalid\""}) {
        const auto out = run("client", {}, {{"action", js("junit")},
                                           {"xml", std::string(R"({"attrs":)") + js(attrs) + '}'}});
        allowed(out); contains(out, R"("adc.ncdc": "failed")", "malformed JUnit");
    }
}

// Beta 0.8 Stage I: five process-result / JUnit integrity cases.
void stage1_exact_head_four_patch_provenance() {
    const auto out = run("stage1");
    allowed(out);
    for (auto patch_version : {"0.8.1", "0.8.2", "0.8.3", "0.8.4"})
        contains(out, js(patch_version), "required patch coverage");
    contains(out, R"("not_executed")", "unrun client explicitly marked");
    contains(out, R"("AirDC++")", "AirDC++ inventory");
}
void stage1_missing_or_skipped_required_case() {
    for (auto name : {"adc.sch.process", "adcs.tls_security.process",
                      "accounts.adc_authentication.process", "adc.capabilities.ncdc"})
        rejected(run("stage1", {}, {{"xml", R"({"kind":"missing","name":)" + js(name) + '}'}}));
    for (auto status : {"notrun", "skipped"})
        rejected(run("stage1", {}, {{"xml", R"({"kind":"case_status","name":"adc.ctm.process","value":)"
                                            + js(status) + '}'}}), "missing/failed");
}
void stage1_duplicate_nonfinite_duration() {
    rejected(run("stage1", {}, {{"xml", R"({"kind":"duplicate","name":"adc.rcm.process"})"}}),
             "Duplicate");
    for (auto value : {"nan", "inf", "-1", "invalid"})
        rejected(run("stage1", {}, {{"xml", R"({"kind":"case_time","name":"adcs.process","value":)"
                                            + js(value) + '}'}}), "missing/failed");
}
void stage1_failed_skipped_nodes_overrule_run_status() {
    for (const auto& [name, child] : {
             std::pair{"adc.sch.process", "failure"},
             {"adcs.tls_security.process", "error"}, {"adc.ctm.process", "skipped"}}) {
        rejected(run("stage1", {}, {{"xml", R"({"kind":"case_child","name":)" + js(name)
                                           + R"(,"value":)" + js(child) + '}'}}), "missing/failed");
    }
}
void stage1_wrong_head_digest_spoofed_clients() {
    for (const auto& change : {
             patch({"source_sha"}, js(std::string(40, 'd'))),
             patch({"os_image"}, js("ubuntu-22.04")),
             patch({"result"}, js("failed")),
             patch({"git_checkout_head_verified"}, "false")})
        rejected(run("stage1", {change}));
    for (auto client_name : {"DC++", "AirDC++"})
        rejected(run("stage1", {patch({"capabilities", client_name},
                                         R"({"state":"passed","version":"not-executed"})")}),
                 "Unexecuted");
    rejected(run("stage1", {patch({"client", "executable_sha256"}, js("unverified"))}),
             "hash");
    rejected(run("stage1", {patch({"capabilities", "ncdc", "adcs_ctm", "state"},
                                   js("skipped"))}), "Missing or forged");
}

// Beta 0.8 full npm build-chain audit: five cases.
void buildchain_full_runtime_dev_lock_redacted() {
    const auto out = run("buildchain");
    allowed(out);
    contains(out, R"("runtime_and_build_chain_audited": true)", "build-chain audit");
    contains(out, R"("scope_enforced_by_invoking_npm": true)", "real npm scope");
    contains(out, R"("dependency_exceptions": [])", "no dependency exception");
    contains(out, R"("raw_advisories_exported": false)", "raw advisory redacted");
    excludes(out, "private-do-not-log", "redact private package name");
}
void buildchain_high_severity_wrong_head_error() {
    const auto vulnerable = std::vector<std::string>{
        patch({"audit", "metadata", "vulnerabilities", "high"}, "1"),
        patch({"audit", "metadata", "vulnerabilities", "moderate"}, "0"),
        patch({"audit", "vulnerabilities", "synthetic-pkg", "severity"}, js("high"))};
    rejected(run("buildchain", vulnerable, {{"exit", "1"}}));
    rejected(run("buildchain", vulnerable));
    rejected(run("buildchain", {}, {{"checked", js(std::string(40, 'b'))}}));
    rejected(run("buildchain", {}, {{"bad_lock", js("empty")}}));
    rejected(run("buildchain", {}, {{"bad_lock", js("partial")}}));
}
void buildchain_pinned_manifest_and_transitive_integrity() {
    auto out = run("buildchain", {}, {{"action", js("locked")}});
    allowed(out); contains(out, R"("sha256": )", "lock fingerprint");
    rejected(run("buildchain", {patch({"manifest", "dependencies", "runtime"}, js("^1.0.0"))},
                 {{"action", js("locked")}}));
    rejected(run("buildchain", {patch({"lock", "packages", "node_modules/runtime", "resolved"},
                                       js("http://outside.example/pkg.tgz"))},
                 {{"action", js("locked")}}));
    rejected(run("buildchain", {patch({"lock", "packages", "node_modules/ci-build-tool", "integrity"},
                                       js(""))}, {{"action", js("locked")}}));
}
void buildchain_pinned_invocation_flags_and_redaction() {
    const auto out = run("buildchain", {}, {{"action", js("collect")}});
    allowed(out);
    contains(out, R"("--include=dev")", "include dev dependency scope");
    contains(out, R"("--include=prod")", "include production dependency scope");
    excludes(out, R"("--omit)", "no omitted dependency scope");
    contains(out, R"("timeout": 180)", "bounded npm audit");
    contains(out, R"("stderr_devnull": true)", "redacted npm stderr");
    contains(out, R"("status": 0)", "audit success exit");
}
void buildchain_oversized_npm_refused() {
    rejected(run("buildchain", {}, {{"action", js("collect")}, {"oversize", "true"}}),
             "oversized");
}

// Beta 0.8 bounded libFuzzer smoke harness: five cases.
void fuzzsmoke_approved_runner_exact_head() {
    for (auto release : {"22.04", "24.04", "26.04"}) {
        const auto out = run("fuzzsmoke", {}, {{"action", js("main")},
                         {"os", js(std::string("ubuntu-") + release)}, {"release", js(release)}});
        allowed(out); contains(out, R"("allowed": true)", "hosted fuzz allowed");
        contains(out, R"("run_calls": 1)", "one bounded fuzz call");
        contains(out, js(std::string("ubuntu-") + release), "exact Ubuntu image");
    }
    for (const auto& fields : {
             Fields{{"updates", "[]"}, {"action", js("main")}, {"release", js("24.04")}},
             Fields{{"action", js("main")}, {"distro", js("debian")}, {"release", js("13")}}}) {
        const auto out = run("fuzzsmoke", {}, fields);
        allowed(out); contains(out, R"("allowed": false)", "unapproved host");
        contains(out, R"("run_calls": 0)", "must not invoke fuzzer");
    }
    auto out = run("fuzzsmoke", {patch({"RUNNER_ENVIRONMENT"}, js("self-hosted"))},
                   {{"action", js("main")}});
    allowed(out); contains(out, R"("run_calls": 0)", "self-hosted rejected");
}
void fuzzsmoke_completed_bounded_run() {
    const auto out = run("fuzzsmoke", {}, {{"action", js("classify")}});
    allowed(out); contains(out, R"("observed": 1024)", "1024 bounded invocations");
}
void fuzzsmoke_missing_done_sanitizer_timeout() {
    for (const auto& fields : {
             Fields{{"code", "1"}, {"log", js("#1024 DONE")}, {"elapsed", "4"}},
             Fields{{"log", js("#100 pulse")}, {"elapsed", "4"}},
             Fields{{"log", js("#1024 DONE")}, {"elapsed", "181"}},
             Fields{{"log", js("ERROR: AddressSanitizer\n#1024 DONE")}, {"elapsed", "4"}},
             Fields{{"log", js("#1024 DONE")}, {"elapsed", "0"}}})
        rejected(run("fuzzsmoke", {}, fields));
}
void fuzzsmoke_private_seed_bounded_output() {
    const auto out = run("fuzzsmoke", {}, {{"action", js("bounded")}});
    allowed(out); contains(out, R"("observed": 1024)", "bounded seed execution");
    contains(out, R"("corpus_names": ["seed"])", "seed corpus unchanged");
    contains(out, R"("root_names": ["corpus", "fake-fuzzer"])", "no leaked crash artifact");
}
void fuzzsmoke_unbounded_log_symlink_seed() {
    rejected(run("fuzzsmoke", {}, {{"action", js("bounded")},
                                    {"variant", js("huge-log")}}));
    rejected(run("fuzzsmoke", {}, {{"action", js("bounded")},
                                    {"variant", js("symlink")}}), "seed corpus");
}

// Beta 0.9 hosted-package identity: three cases.
void osprov_bounded_public_inventory_and_action_pins() {
    const auto out = run("osprov");
    allowed(out); contains(out, R"("os_image": "ubuntu-24.04")", "hosted image");
    contains(out, R"("pinned_actions_count": 1)", "pinned action inventory");
    contains(out, R"("fully_reproducible_os_build": false)", "not fully reproducible");
    contains(out, R"("owner_release_approval": false)", "no owner approval");
    contains(out, R"("apt_full_installed_inventory_sha256": )", "apt digest");
}
void osprov_wrong_host_image_toolchain() {
    for (const auto& update : {patch({"checked_out"}, js(std::string(40, 'b'))),
                               patch({"os_version"}, js("22.04")),
                               patch({"environment", "RUNNER_ENVIRONMENT"}, js("private")),
                               patch({"compiler"}, js("unknown")), patch({"node"}, js("")),
                               patch({"npm"}, js("latest")), patch({"cmake"}, js("unknown"))})
        rejected(run("osprov", {update}));
}
void osprov_missing_duplicate_forged_apt() {
    for (auto variant : {"missing-ncdc", "duplicate-gxx", "wrong-path",
                         "untrusted-version", "extra-architecture"})
        rejected(run("osprov", {}, {{"variant", js(variant)}}));
}

// Beta 0.9 security envelope: two independent non-production validations.
void security_three_workloads_bounded_faults() {
    const auto out = run("security");
    allowed(out); contains(out, R"("windows_per_transport": 3)", "three windows");
    contains(out, R"("bounded_fault_case_count": 5)", "five bounded faults");
    contains(out, R"("across_protocol_capacity_equivalence": false)", "no cross-protocol capacity");
    contains(out, R"("production_sla_or_capacity_approved": false)", "no SLA approval");
}
void security_wrong_head_forged_resources_fail() {
    for (const auto& damage : {
             patch({"2", "profiles", "adc", "max_observed_p99_ms"}, "999"),
             patch({"0", "windows", "adcs", "0", "successful_requests_per_second"}, "999"),
             patch({"4", "source_sha"}, js(std::string(40, 'd'))),
             patch({"4", "compiler_version"}, js("14.0.0")),
             patch({"4", "npm_lock_sha256"}, js(std::string(64, 'd'))),
             patch({"4", "fully_reproducible_os_build"}, "true")})
        rejected(run("security", {damage}));
    rejected(run("security", {}, {{"nan", js("p50")}}));
    rejected(run("security", {}, {{"nan", js("fault")}}));
}

// Beta 0.9 Stage I: four exact-head process-evidence checks.
void stage09_1_all_processes_but_external_client_unqualified() {
    const auto out = run("stage09_1");
    allowed(out); contains(out, R"("stage1_complete": false)", "stage I remains partial");
    contains(out, R"("result": "partial_evidence_only")", "honest evidence scope");
    contains(out, R"("candidate_only")", "EiskaltDC++ unexecuted");
    excludes(out, R"("state": "passed", "version": "3.0")", "no forged client qualification");
}
void stage09_1_skipped_missing_or_failing() {
    for (auto name : {"adc.res.process", "adc.rcm.process", "adcs.tls_security.process"})
        rejected(run("stage09_1", {}, {{"xml", R"({"kind":"missing","name":)" + js(name) + '}'}}));
    for (auto value : {"failure", "error", "skipped"})
        rejected(run("stage09_1", {}, {{"xml", R"({"kind":"case_child","name":"adc.res.process","value":)"
                                              + js(value) + '}'}}));
    for (auto value : {"nan", "inf", "-1"})
        rejected(run("stage09_1", {}, {{"xml", R"({"kind":"case_time","name":"adc.res.process","value":)"
                                              + js(value) + '}'}}));
}
void stage09_1_wrong_head_forged_client_digest() {
    rejected(run("stage09_1", {}, {{"sha", js(std::string(40, 'd'))}}));
    rejected(run("stage09_1", {patch({"capabilities", "AirDC++"},
                                  R"({"state":"passed","version":"3.0"})")}));
    rejected(run("stage09_1", {patch({"client", "package_sha256"}, js("unauthenticated"))}));
}
void stage09_1_duplicate_junit() {
    rejected(run("stage09_1", {}, {{"xml", R"({"kind":"duplicate","name":"adc.res.process"})"}}),
             "Duplicate");
}

// Beta 0.9 Stage III: two real JSON proof-gate checks.
void stage09_3_exact_head_evidence() {
    const auto out = run("stage09_3");
    allowed(out);
    contains(out, R"("beta_0_9_12_actual_systemd_cpp_and_node_ci_verified": true)", "service CI");
    contains(out, R"("production_deployment_or_rollback_proven": false)", "no prod deploy");
    rejected(run("stage09_3", {}, {{"sha", js(std::string(39, 'b'))}}), "exact SHA");
    rejected(run("stage09_3", {}, {{"sha", js(std::string(40, 'b'))}}), "bound to");
}
void stage09_3_missing_historical_login_or_node_hardening() {
    for (const auto& damage : {
             patch({"dpkg", "historical_maintenance_actual_password_totp_and_browser_passkey"},
                   "false"),
             patch({"dpkg", "historical_maintenance_pinned_status_adapter_ci_only"}, "false"),
             patch({"node", "loopback_only_listener"}, "false")})
        rejected(run("stage09_3", {damage}), "required executed proof");
}

// Beta 0.7 Release Candidate: four synthetic source/artifact consistency tests.
void release07_synthetic_no_release_or_github_approval() {
    const auto out = run("release07");
    allowed(out); contains(out, R"("mandatory_redacted_reports_checked": 21)", "all offline reports");
    contains(out, R"("github_run_authenticity_independently_verified": false)", "no GitHub claim");
    contains(out, R"("merge_authorized": false)", "no merge");
    contains(out, R"("production_deployment_authorized": false)", "no production deploy");
}
void release07_wrong_sha_advisory_missing_report() {
    rejected(run("release07", {}, {{"report_file", js("beta07-npm-audit.json")},
                                   {"report_updates", '[' + patch({"source_sha"},
                                                       js(std::string(40, 'b'))) + ']'}}));
    rejected(run("release07", {}, {{"report_file", js("beta07-npm-audit.json")},
                                   {"report_updates", '[' + patch({"unreviewed_high_or_critical"}, "1") + ']'}}));
    rejected(run("release07", {}, {{"report_file", js("beta07-npm-audit.json")},
                                   {"missing_report", "true"}}));
}
void release07_pending_job_never_overridden() {
    rejected(run("release07", {}, {{"manifest_updates", '[' +
        patch({"jobs", "0", "status"}, js("in_progress")) + ']'}}));
}
void release07_benchmark_fault_sbom_and_version() {
    for (const auto& [filename, change] : {
             std::pair{"beta07-transport-performance.json",
                 patch({"profiles", "adc", "samples"}, "1")},
             {"beta07-transport-performance.json",
                 patch({"profiles", "adcs", "ci_regression_envelope_passed"}, "false")},
             {"beta07-bounded-faults.json", patch({"case_seconds", "adc.login.process"}, "241")},
             {"beta07-supply-chain.json", patch({"npm_lock_sha256"}, js(std::string(64, 'b')))},
             {"beta07-supply-chain.json", patch({"sbom_components", "0", "integrity_sha256"},
                                                   js("bad"))}})
        rejected(run("release07", {}, {{"report_file", js(filename)},
                                       {"report_updates", '[' + change + ']'}}));
    rejected(run("release07", {}, {{"report_file", js("beta07-transport-performance.json")},
                                   {"nan_path", R"(["profiles","authenticated_https","min_success_rps"] )"}}));
    rejected(run("release07", {}, {{"package_version", js("0.6.20")}}), "Unaligned npm");
}

std::string replacement(std::string_view file, std::string_view from,
                        std::string_view into) {
    return R"({"filename":)" + js(file) + R"(,"old":)" + js(from)
           + R"(,"new":)" + js(into) + '}';
}
// Stage VI static preflight: six cases with copied read-only source fixtures.
void stage6_exact_active_no_owner_approval() {
    for (auto image : {"ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"}) {
        const auto out = run("stage6", {}, {{"os", js(image)}});
        allowed(out);
        contains(out, R"("status": "NO-GO")", "stage VI no go");
        contains(out, std::string(SHA), "matching SHA");
        contains(out, R"("release_tag_or_production_deployment_authorized": false)",
                 "production not authorized");
        for (auto flag : {"complete_final_sha_github_ci_verified",
                          "artifact_zips_independently_hashed", "stage_v_documentation_accepted",
                          "owner_release_acceptance_recorded"})
            contains(out, js(flag) + ": false", "missing final approval");
    }
}
void stage6_wrong_sha_os_identity() {
    for (const auto& args : {Fields{{"sha", js("bad")}},
                             Fields{{"sha", js(std::string(40, '0'))}},
                             Fields{{"os", js("ubuntu-20.04")}},
                             Fields{{"os", js("ubuntu-28.04")}},
                             Fields{{"os", js("debian-13")}}})
        rejected(run("stage6", {}, args));
}
void stage6_missing_brand_old_identity() {
    for (const auto& item : {
             replacement("src/main.cpp", "dc24h.eu", "old-server"),
             replacement("webadmin/index.html", "dc24h.eu", "old-name"),
             replacement("webadmin/src/App.tsx", "{PRODUCT_NAME}", "dc24h.eu High Starter"),
             replacement("src/adc/user_list.cpp", "NIdc24h.eu", "NIdc24h.eu-twilight"),
             replacement("src/adc/user_list.cpp", "DEDirect Connect hub", "DEGuest login alpha"),
             replacement("webadmin/src/languages/pl/index.ts", "Dla ${PRODUCT_NAME}", "Dla starej nazwy"),
             replacement("webadmin/src/languages/us/index.ts", "Built for ${PRODUCT_NAME}",
                         "Built for the old name")})
        rejected(run("stage6", {}, {{"action", js("mutation")}, {"mutation", item}}));
}
void stage6_strict_status_passkey_origin() {
    for (const auto& item : {
             replacement("src/api/server.cpp", "dc24h.eu", "dc24h.eu-twilight"),
             replacement("webadmin/src/lib/status.ts",
                 "server.product_id === PRODUCT_ID && server.name === PRODUCT_NAME",
                 "server.name === PRODUCT_NAME"),
             replacement("webadmin/server/remote-webauthn.ts", "expectedRPID: rpID",
                 "expectedRPID: 'other'"),
             replacement("webadmin/server/remote-webauthn.ts", "expectedOrigin: origin",
                 "expectedOrigin: 'https://other.invalid'"),
             replacement("webadmin/server/remote-gateway.ts", "req.headers.origin !== options.origin", "false")})
        rejected(run("stage6", {}, {{"action", js("mutation")}, {"mutation", item}}));
}
void stage6_marker_service_user_repo_guard() {
    for (const auto& item : {
             replacement("config/dc24h.service.example", "Conflicts=dc24h-twilight.service", "# removed"),
             replacement("config/dc24h.service.example",
                 "AssertPathExists=/etc/dc24h/dc24h-unit-migration-approved", "# removed"),
             replacement("config/dc24h.sysusers.example", "u dc24h -", "u other -"),
             replacement("config/apache2-webadmin-https.conf.example", "ServerName dc24h.eu",
                 "ServerName other.invalid"),
             replacement(".github/workflows/build.yml",
                 "github.repository == 'adrianf87/dc24h.eu'", "github.repository == 'other/repo'"),
             replacement("README.md", "High Starter v0.9.20-rc.1 pre-release",
                 "is the original project"),
             replacement("webadmin/package.json", "dc24h-webadmin", "old-package")})
        rejected(run("stage6", {}, {{"action", js("mutation")}, {"mutation", item}}));
}
void stage6_bounded_redacted_no_automatic_go() {
    const auto out = run("stage6", {}, {{"action", js("fixture")}});
    allowed(out); contains(out, R"("github_workflows_checked": 6)", "six workflows");
    contains(out, R"("release_tag_or_production_deployment_authorized": false)", "no release");
    excludes(out, "password", "no password in report");
}

// Stage IV migration gate: four cases.
void migration4_standalone_cli_pinned_history() {
    const auto out = run("migration4", {}, {{"cli", "true"}});
    allowed(out); contains(out, R"("exit": 0)", "standalone CLI completed");
    contains(out, std::string(40, 'b'), "pinned historical SHA");
}
void migration4_complete_ci_only() {
    const auto out = run("migration4");
    allowed(out);
    contains(out, R"("actual_old_new_old_package_and_unit_rehearsal_verified": true)",
             "synthetic migration rehearsal");
    contains(out, R"("production_upgrade_or_migration_authorized": false)", "no prod upgrade");
}
void migration4_each_proof_missing_or_false() {
    for (int i = 0; i < 12; ++i) {
        for (auto remove : {true, false})
            rejected(run("migration4", {}, {{"proof", js("indexed")},
                             {"proof_index", std::to_string(i)},
                             {"remove_proof", remove ? "true" : "false"}}));
    }
}
void migration4_wrong_sha_os_packages_claims() {
    for (const auto& change : {patch({"source_sha"}, js(std::string(40, 'a'))),
                               patch({"previous_sha"}, js(std::string(40, 'f'))),
                               patch({"os_image"}, js("ubuntu-20.04")),
                               patch({"legacy_package"}, js("dc24h")),
                               patch({"twilight_package"}, js("dc24h-twilight")),
                               patch({"production_deployment_or_migration_claim"}, "true"),
                               patch({"legacy_hub_sha256"}, js("bad")),
                               patch({"twilight_hub_sha256"}, js(std::string(64, 'c')))})
        rejected(run("migration4", {change}));
    rejected(run("migration4", {}, {{"sha", js("bad")}}));
    rejected(run("migration4", {}, {{"os", js("ubuntu-20.04")}}));
}

// Beta 0.8 authenticated recovery: four exact-pair/non-replay cases.
void recoveryauth_six_components_once_untouched() {
    const auto out = run("recoveryauth");
    allowed(out); contains(out, R"("authenticated": true)", "signed pair verified");
    contains(out, R"("verified_components": 6)", "six private components");
    contains(out, R"("ledger_initially_empty": true)", "read-only verification");
    contains(out, R"("anti_reuse_recorded": true)", "one-use ledger commit");
    contains(out, R"("inputs_preserved": true)", "inputs untouched");
    contains(out, R"("restore_created": false)", "no real restore");
    contains(out, R"("replay_denied": 2)", "two replay pathways denied");
}
void recoveryauth_unknown_key_tag_and_pair_refused() {
    rejected(run("recoveryauth", {}, {{"action", js("unknown-key")}}), "Unknown-key");
    rejected(run("recoveryauth", {}, {{"action", js("other-key")}}), "Unknown-key");
    rejected(run("recoveryauth", {}, {{"action", js("bad-schema")}}), "Invalid authenticated recovery format");
    rejected(run("recoveryauth", {}, {{"action", js("altered-dump")}}), "recovery pair mismatch");
}
void recoveryauth_corrupt_missing_ledger_cannot_reset() {
    rejected(run("recoveryauth", {}, {{"action", js("corrupt-ledger")}}),
             "Invalid authenticity anti-reuse ledger");
    rejected(run("recoveryauth", {}, {{"action", js("missing-ledger")}}), "No such file");
    rejected(run("recoveryauth", {}, {{"action", js("duplicate-ledger")}}), "FileExistsError");
}
void recoveryauth_cli_redacted_rejection() {
    const auto out = run("recoveryauth", {}, {{"action", js("cli")}});
    allowed(out); contains(out, R"("exit": 1)", "CLI refusal");
    contains(out, R"("path_exposed": false)", "private path redacted");
    contains(out, R"("secret_exposed": false)", "key contents redacted");
}

// Beta 0.9 Release Candidate: six independent synthetic NO-GO constraints.
void release09_offline_records_no_go() {
    const auto out = run("release09");
    allowed(out); contains(out, R"("status": "NO-GO")", "offline no-go");
    contains(out, R"("final_github_authenticity_required": true)", "needs GitHub proof");
    contains(out, R"("merge_authorized": false)", "no merge approval");
    contains(out, R"("locally_consistent_sanitized_reports": 20)", "local report count");
}
void release09_wrong_head_missing_audit_tsan_fuzz_version() {
    rejected(run("release09", {}, {{"sha", js(std::string(40, 'b'))}}));
    rejected(run("release09", {}, {{"report_file", js("beta08-build-chain-audit.json")},
                                   {"report_updates", '[' + patch({"scope_enforced_by_invoking_npm"},
                                                         "false") + ']'}}));
    rejected(run("release09", {}, {{"report_file", js("beta08-build-chain-audit.json")},
                                   {"missing_report", "true"}}));
}
void release09_github_zip_digest_owner_separate() {
    const auto out = run("release09", {}, {{"github_mode", js("pr")}});
    allowed(out); contains(out, R"("independently_hashed_artifact_evidence_present": true)",
                           "independent zip digest");
    contains(out, R"("owner_release_approval": false)", "no owner approval");
    rejected(run("release09", {}, {{"github_mode", js("pr")},
                                    {"github_updates", '[' + patch({"artifact_sha256_independently_verified"},
                                                            "false") + ']'}}));
}
void release09_fix_pass_no_rc_authorization() {
    const auto out = run("release09", {}, {{"github_mode", js("fix-pass")}});
    allowed(out); contains(out, R"("status": "NO-GO")", "fix-pass no-go");
    contains(out, R"("merge_authorized": false)", "fix-pass no merge");
    rejected(run("release09", {}, {{"github_mode", js("fix-pass")},
                {"github_updates", '[' + remove({"workflow_run_ids", "beta09-stage4-storage.yml"}) + ']'}}));
}
void release09_postmerge_main_no_owner_approval() {
    const auto out = run("release09", {}, {{"github_mode", js("main")}});
    allowed(out); contains(out, R"("status": "NO-GO")", "main no-go");
    contains(out, R"("independently_hashed_artifact_evidence_present": true)", "hash validation");
    for (auto flag : {"final_github_authenticity_required", "owner_release_approval",
                      "merge_authorized", "production_deployment_authorized"})
        contains(out, js(flag) + ": false", "no release authority");
    for (const auto& change : {patch({"branch"}, js("beta-0.9.x-stage-full-fix-pass")),
                               patch({"mode"}, js("fix-pass")),
                               patch({"source_sha"}, js(std::string(40, 'b'))),
                               patch({"repository"}, js("adrianf87/dc24h.eu-twilight")),
                               patch({"github_api_metadata_verified"}, "false"),
                               patch({"artifact_sha256_independently_verified"}, "false"),
                               patch({"owner_release_approval"}, "true"),
                               patch({"merge_authorized"}, "true"),
                               patch({"production_deployment_authorized"}, "true"),
                               remove({"workflow_run_ids", "beta09-stage4-storage.yml"}),
                               patch({"workflow_run_ids", "build.yml", "attempt"}, "0")})
        rejected(run("release09", {}, {{"github_mode", js("main")},
                                       {"github_updates", '[' + change + ']'}}));
}
void release09_malicious_perf_resource_unpinned_dependency() {
    for (const auto& change : {patch({"profiles", "adc", "min_success_rps"}, "0"),
                               patch({"profiles", "adc", "max_cpu_percent_one_core"}, "500"),
                               patch({"profiles", "adc", "rss_growth_kib"}, "9999999")})
        rejected(run("release09", {}, {{"report_file", js("beta09-security-envelope.json")},
                                     {"report_updates", '[' + change + ']'}}));
    rejected(run("release09", {}, {{"report_file", js("beta09-security-envelope.json")},
                                    {"nan_path", R"(["profiles","adc","max_observed_p99_ms"])"}}));
    rejected(run("release09", {}, {{"package_unpinned", "true"}}));
}

// Beta 0.7 recovery preflight: 14 non-destructive SQL/private fixture checks.
void recovery07_paired_six_component_readonly() {
    const auto out = run("recovery07");
    allowed(out);
    contains(out, R"("verified_components": 6)", "six files authenticated");
    contains(out, R"("sql_export_applied_migration_rows": 11)", "migration rows");
    contains(out, R"("sql_export_shape_checked": true)", "SQL shape checked");
    contains(out, R"("sql_export_migration_identity_checked": true)", "migration identities");
    contains(out, R"("fresh_targets_checked": 2)", "two fresh targets");
    for (auto flag : {"restore_performed", "schema_v11_verified_after_import",
                      "writers_quiescent_verified", "sql_created", "gateway_created", "root_path_exposed"})
        contains(out, js(flag) + ": false", "no private state effects");
    excludes(out, "CREATE TABLE", "raw SQL not emitted");
}
void recovery07_existing_database_alias_nested_refused() {
    for (auto variant : {"existing-sql", "snapshot-nested", "pair-nested",
                         "dangling", "nested-destination"})
        rejected(run("recovery07", {}, {{"action", js("target")}, {"variant", js(variant)}}));
}
void recovery07_symlink_ancestor_refused_without_writing() {
    rejected(run("recovery07", {}, {{"action", js("target")},
                                    {"variant", js("alias-parent")}}), "Symlink");
}
void recovery07_cross_generation_corrupt_partial_refuse() {
    rejected(run("recovery07", {}, {{"action", js("wrong-sha")}}), "different source commit");
    rejected(run("recovery07", {}, {{"action", js("tampered-sql")}}));
    rejected(run("recovery07", {}, {{"action", js("missing-private")}}));
}
void recovery07_valid_hash_not_wrong_schema_version() {
    for (auto variant : {"no-migrations", "wrong-version", "not-applied"})
        rejected(run("recovery07", {}, {{"action", js("sql-forged")},
                                        {"variant", js(variant)}}));
}
void recovery07_wrong_migration_name_checksum() {
    for (auto variant : {"wrong-name", "wrong-checksum"})
        rejected(run("recovery07", {}, {{"action", js("sql-forged")},
                                        {"variant", js(variant)}}), "migration identity");
}
void recovery07_symlink_fifo_worldread_sql() {
    for (auto variant : {"symlink", "fifo", "world-readable"})
        rejected(run("recovery07", {}, {{"action", js("sql-path")},
                                        {"variant", js(variant)}}));
}
void recovery07_source_change_after_valid_pair() {
    rejected(run("recovery07", {}, {{"action", js("changed-after-validation")}}),
             "recovery pair mismatch");
}
void recovery07_mariadb_whitespace_fractional_timestamp() {
    const auto out = run("recovery07", {}, {{"action", js("sql-forged")},
                                          {"variant", js("fractional")}});
    allowed(out);
    contains(out, R"("sql_export_applied_migration_rows": 11)", "11 fractional rows");
}
void recovery07_multiline_values_strict_bounds() {
    const auto valid = run("recovery07", {}, {{"action", js("sql-forged")},
                                            {"variant", js("multiline")}});
    allowed(valid); contains(valid, R"("row_count": 11)", "11 multiline migration rows");
    rejected(run("recovery07", {}, {{"action", js("sql-forged")},
                                    {"variant", js("multiline-incomplete")}}),
             "Incomplete or oversized");
}
void recovery07_parser_rejects_extra_sql_between_rows() {
    rejected(run("recovery07", {}, {{"action", js("sql-forged")},
                                    {"variant", js("injected-sql")}}), "Malformed migration export");
}
void recovery07_structural_diagnostic_no_private_values() {
    const auto out = run("recovery07", {}, {{"action", js("row-shape")}});
    allowed(out); contains(out, R"("valid": "fields5_nqqzq")", "five fields redacted");
    contains(out, R"("invalid": "missing_tuple")", "missing tuple bounded");
    excludes(out, "PersonallyIdentifyingAccountName", "no account name leak");
}
void recovery07_cli_refusal_never_outputs_private_paths() {
    const auto out = run("recovery07", {}, {{"action", js("cli")}});
    allowed(out); contains(out, R"("exit": 1)", "no CLI acceptance");
    contains(out, R"("path_exposed": false)", "no secret path in stderr");
    contains(out, R"("sql_exposed": false)", "no dump SQL in stderr");
}
void recovery07_oversized_sql_line_refused() {
    rejected(run("recovery07", {}, {{"action", js("sql-forged")},
                                    {"variant", js("oversized-line")}}), "Oversized migration export line");
}

// Beta 0.7 Stage I completion manifest: two cases.
void completion07_synthetic_positive_not_release() {
    const auto out = run("completion07");
    allowed(out); contains(out, R"("accepted_patches": 20)", "twenty patch checks");
    contains(out, R"("successful_required_jobs": 17)", "seventeen hosted jobs");
    for (auto flag : {"stage2_complete", "five_post_stage_fix_passes_complete",
                      "merge_authorized", "production_deployment_authorized"})
        contains(out, js(flag) + ": false", "no implicit authorization");
}
void completion07_skipped_pending_wrong_sha_missing_patch() {
    for (const auto& change : {
             patch({"jobs", "0", "conclusion"}, js("skipped")),
             patch({"jobs", "0", "status"}, js("queued")),
             patch({"jobs", "0", "head_sha"}, js(std::string(40, 'b'))),
             remove({"jobs", "0"}), patch({"patches", "0.7.19"}, "false"),
             patch({"artifacts", "real_passkey"}, "false"),
             patch({"version"}, js("beta-0.6.16"))})
        rejected(run("completion07", {change}));
    rejected(run("completion07", {}, {{"variant", js("duplicate-job")}}));
}

// Three transport profiles and all window measurements, two cases.
void perfmatrix_complete_three_profiles_not_sla() {
    const auto out = run("perfmatrix");
    allowed(out);
    for (auto profile : {"adc", "adcs", "authenticated_https"})
        contains(out, js(profile), "all required protocols");
    contains(out, R"("production_capacity_or_sla_claim": false)", "no production SLA");
    contains(out, R"("across_protocol_rps_directly_comparable": false)", "not comparable");
    contains(out, R"("samples": 96)", "TCP window samples");
    contains(out, R"("samples": 24)", "HTTP window samples");
}
void perfmatrix_wrong_sha_partial_resources_forged_throughput() {
    for (const auto& damage : {
             patch({"adc", "source_sha"}, js(std::string(40, 'b'))),
             remove({"adc", "windows", "adcs", "2"}),
             patch({"adc", "windows", "adc", "0", "p99_ms"}, "2000"),
             patch({"adc", "windows", "adc", "0", "successful_requests_per_second"}, "100"),
             patch({"https", "beta07_three_windows", "0", "failure"}, "1"),
             patch({"https", "beta07_three_windows", "0", "rss_before_kib", "apache"}, "null"),
             patch({"https", "beta07_three_windows", "0", "rate_limit_safe_batch_spacing_ms"}, "0"),
             patch({"adc", "windows", "adc", "0", "p99_ms"}, "1"),
             patch({"adc", "windows", "adc", "0", "latency_samples_ms"}, "[1,1,1]"),
             patch({"https", "beta07_three_windows", "0", "p50_ms"}, "0"),
             patch({"https", "beta07_three_windows", "0", "latency_samples_ms"}, "[20,20]"),
             patch({"https", "beta07_three_windows", "0", "cpu_mean_percent_one_core_by_process",
                    "gateway"}, "0")})
        rejected(run("perfmatrix", {damage}));
}

// Beta 0.8 transport digest recomputation: two cases.
void transport08_recomputed_samples_toolchain() {
    const auto out = run("transport08");
    allowed(out); contains(out, R"("cross_protocol_throughput_equivalent": false)",
                           "no cross protocol throughput claim");
    contains(out, R"("production_sla_or_capacity_claim": false)", "no capacity claim");
    contains(out, R"("adc_window_input_sha256": )", "hashed raw ADC window input");
    contains(out, R"("profiles": {)", "recomputed transport profiles");
}
void transport08_forged_metrics_incomplete_build_identity() {
    rejected(run("transport08", {patch({"profiles", "adc", "min_success_rps"}, "9")}));
    rejected(run("transport08", {}, {{"compiler", js("unknown compiler")}}));
    rejected(run("transport08", {}, {{"lock", js("wrong")}}));
    rejected(run("transport08", {}, {{"variant", js("failed-https")}}));
}

struct Case {
    std::string_view group, name;
    void (*func)();
};
constexpr Case cases[] = {
    {"endurance", "pinned_stage1_measurements", endurance_pinned_stage1_measurements},
    {"endurance", "incomplete_failed_overbudget", endurance_incomplete_failed_overbudget},
    {"endurance", "fabricated_throughput_and_cpu", endurance_fabricated_throughput_and_cpu},
    {"endurance", "rss_every_window", endurance_rss_every_window},
    {"endurance", "reference_provenance", endurance_reference_provenance_cannot_be_fabricated},
    {"endurance", "release_requires_real_sha", endurance_release_requires_real_sha},
    {"budget", "full_actor_requires_expiration", budget_full_actor_requires_expiration},
    {"budget", "free_or_expired", budget_free_or_expired},
    {"budget", "global_is_respected", budget_global_is_respected},
    {"budget", "missing_or_unknown_key", budget_missing_or_unknown_key},
    {"budget", "invalid_future_window", budget_invalid_future_window},
    {"npm", "moderate_verified_redacted", npm_moderate_verified_redacted},
    {"npm", "high_critical_wrong_head_network", npm_high_critical_wrong_head_network},
    {"npm", "missing_catalog_partial_output", npm_missing_catalog_partial_output},
    {"fuzz", "two_profiles_no_production_claim", fuzz_two_profiles_no_production_claim},
    {"fuzz", "wrong_head_partial_unbounded", fuzz_wrong_head_partial_unbounded},
    {"supply", "exact_source_lock_inventory", supply_exact_source_lock_inventory},
    {"supply", "wrong_head_unpinned_yml", supply_wrong_head_unpinned_yml},
    {"supply", "missing_integrity", supply_missing_integrity},
    {"supply", "yaml_and_root_lock_drift", supply_yaml_and_root_lock_drift},
    {"stage2", "positive_no_physical_or_production", stage2_positive_no_physical_or_production},
    {"stage2", "wrong_head_restore_or_auth", stage2_wrong_head_restore_or_auth},
    {"stage2", "missing_duplicate_failed_browser", stage2_missing_duplicate_failed_browser},
    {"stage2", "bad_sha_image", stage2_bad_sha_image},
    {"client", "real_process_matrix_no_untested_claim", client_real_process_matrix_no_untested_claim},
    {"client", "missing_failed_or_skipped_case", client_missing_failed_or_skipped_case},
    {"client", "invalid_sha_or_unverified_digest", client_invalid_sha_or_unverified_digest},
    {"client", "exact_hosted_runner_only", client_exact_hosted_runner_only},
    {"client", "junit_skips_fail_duplicates", client_junit_skips_fail_duplicates},
    {"client", "unrun_invalid_junit", client_unrun_invalid_junit},
    {"stage1", "exact_head_four_patch_provenance", stage1_exact_head_four_patch_provenance},
    {"stage1", "missing_or_skipped_required_case", stage1_missing_or_skipped_required_case},
    {"stage1", "duplicate_nonfinite_duration", stage1_duplicate_nonfinite_duration},
    {"stage1", "failed_skipped_nodes_overrule_run_status", stage1_failed_skipped_nodes_overrule_run_status},
    {"stage1", "wrong_head_digest_spoofed_clients", stage1_wrong_head_digest_spoofed_clients},
    {"buildchain", "full_runtime_dev_lock_redacted", buildchain_full_runtime_dev_lock_redacted},
    {"buildchain", "high_severity_wrong_head_error", buildchain_high_severity_wrong_head_error},
    {"buildchain", "pinned_manifest_and_transitive_integrity", buildchain_pinned_manifest_and_transitive_integrity},
    {"buildchain", "pinned_invocation_flags_and_redaction", buildchain_pinned_invocation_flags_and_redaction},
    {"buildchain", "oversized_npm_refused", buildchain_oversized_npm_refused},
    {"fuzzsmoke", "approved_runner_exact_head", fuzzsmoke_approved_runner_exact_head},
    {"fuzzsmoke", "completed_bounded_run", fuzzsmoke_completed_bounded_run},
    {"fuzzsmoke", "missing_done_sanitizer_timeout", fuzzsmoke_missing_done_sanitizer_timeout},
    {"fuzzsmoke", "private_seed_bounded_output", fuzzsmoke_private_seed_bounded_output},
    {"fuzzsmoke", "unbounded_log_symlink_seed", fuzzsmoke_unbounded_log_symlink_seed},
    {"osprov", "bounded_public_inventory_and_action_pins", osprov_bounded_public_inventory_and_action_pins},
    {"osprov", "wrong_host_image_toolchain", osprov_wrong_host_image_toolchain},
    {"osprov", "missing_duplicate_forged_apt", osprov_missing_duplicate_forged_apt},
    {"security", "three_workloads_bounded_faults", security_three_workloads_bounded_faults},
    {"security", "wrong_head_forged_resources_fail", security_wrong_head_forged_resources_fail},
    {"stage09_1", "all_processes_but_external_client_unqualified", stage09_1_all_processes_but_external_client_unqualified},
    {"stage09_1", "skipped_missing_or_failing", stage09_1_skipped_missing_or_failing},
    {"stage09_1", "wrong_head_forged_client_digest", stage09_1_wrong_head_forged_client_digest},
    {"stage09_1", "duplicate_junit", stage09_1_duplicate_junit},
    {"stage09_3", "exact_head_evidence", stage09_3_exact_head_evidence},
    {"stage09_3", "missing_historical_login_or_node_hardening", stage09_3_missing_historical_login_or_node_hardening},
    {"release07", "synthetic_no_release_or_github_approval", release07_synthetic_no_release_or_github_approval},
    {"release07", "wrong_sha_advisory_missing_report", release07_wrong_sha_advisory_missing_report},
    {"release07", "pending_job_never_overridden", release07_pending_job_never_overridden},
    {"release07", "benchmark_fault_sbom_and_version", release07_benchmark_fault_sbom_and_version},
    {"stage6", "exact_active_no_owner_approval", stage6_exact_active_no_owner_approval},
    {"stage6", "wrong_sha_os_identity", stage6_wrong_sha_os_identity},
    {"stage6", "missing_brand_old_identity", stage6_missing_brand_old_identity},
    {"stage6", "strict_status_passkey_origin", stage6_strict_status_passkey_origin},
    {"stage6", "marker_service_user_repo_guard", stage6_marker_service_user_repo_guard},
    {"stage6", "bounded_redacted_no_automatic_go", stage6_bounded_redacted_no_automatic_go},
    {"migration4", "standalone_cli_pinned_history", migration4_standalone_cli_pinned_history},
    {"migration4", "complete_ci_only", migration4_complete_ci_only},
    {"migration4", "each_proof_missing_or_false", migration4_each_proof_missing_or_false},
    {"migration4", "wrong_sha_os_packages_claims", migration4_wrong_sha_os_packages_claims},
    {"recoveryauth", "six_components_once_untouched", recoveryauth_six_components_once_untouched},
    {"recoveryauth", "unknown_key_tag_and_pair_refused", recoveryauth_unknown_key_tag_and_pair_refused},
    {"recoveryauth", "corrupt_missing_ledger_cannot_reset", recoveryauth_corrupt_missing_ledger_cannot_reset},
    {"recoveryauth", "cli_redacted_rejection", recoveryauth_cli_redacted_rejection},
    {"release09", "offline_records_no_go", release09_offline_records_no_go},
    {"release09", "wrong_head_missing_audit_tsan_fuzz_version", release09_wrong_head_missing_audit_tsan_fuzz_version},
    {"release09", "github_zip_digest_owner_separate", release09_github_zip_digest_owner_separate},
    {"release09", "fix_pass_no_rc_authorization", release09_fix_pass_no_rc_authorization},
    {"release09", "postmerge_main_no_owner_approval", release09_postmerge_main_no_owner_approval},
    {"release09", "malicious_perf_resource_unpinned_dependency", release09_malicious_perf_resource_unpinned_dependency},
    {"recovery07", "paired_six_component_readonly", recovery07_paired_six_component_readonly},
    {"recovery07", "existing_database_alias_nested_refused", recovery07_existing_database_alias_nested_refused},
    {"recovery07", "symlink_ancestor_refused_without_writing", recovery07_symlink_ancestor_refused_without_writing},
    {"recovery07", "cross_generation_corrupt_partial_refuse", recovery07_cross_generation_corrupt_partial_refuse},
    {"recovery07", "valid_hash_not_wrong_schema_version", recovery07_valid_hash_not_wrong_schema_version},
    {"recovery07", "wrong_migration_name_checksum", recovery07_wrong_migration_name_checksum},
    {"recovery07", "symlink_fifo_worldread_sql", recovery07_symlink_fifo_worldread_sql},
    {"recovery07", "source_change_after_valid_pair", recovery07_source_change_after_valid_pair},
    {"recovery07", "mariadb_whitespace_fractional_timestamp", recovery07_mariadb_whitespace_fractional_timestamp},
    {"recovery07", "multiline_values_strict_bounds", recovery07_multiline_values_strict_bounds},
    {"recovery07", "parser_rejects_extra_sql_between_rows", recovery07_parser_rejects_extra_sql_between_rows},
    {"recovery07", "structural_diagnostic_no_private_values", recovery07_structural_diagnostic_no_private_values},
    {"recovery07", "cli_refusal_never_outputs_private_paths", recovery07_cli_refusal_never_outputs_private_paths},
    {"recovery07", "oversized_sql_line_refused", recovery07_oversized_sql_line_refused},
    {"completion07", "synthetic_positive_not_release", completion07_synthetic_positive_not_release},
    {"completion07", "skipped_pending_wrong_sha_missing_patch", completion07_skipped_pending_wrong_sha_missing_patch},
    {"perfmatrix", "complete_three_profiles_not_sla", perfmatrix_complete_three_profiles_not_sla},
    {"perfmatrix", "wrong_sha_partial_resources_forged_throughput", perfmatrix_wrong_sha_partial_resources_forged_throughput},
    {"transport08", "recomputed_samples_toolchain", transport08_recomputed_samples_toolchain},
    {"transport08", "forged_metrics_incomplete_build_identity", transport08_forged_metrics_incomplete_build_identity},
};
static_assert(std::size(cases) == 100);
}  // namespace

int main(int argc, char** argv) {
    if (argc != 2 && argc != 3) {
        std::cerr << "Usage: native_policy_extended_tests SOURCE_ROOT [group]\n";
        return 2;
    }
    root = fs::absolute(argv[1]);
    const std::string_view selected = argc == 3 ? argv[2] : "";
    int executed = 0, failed = 0;
    for (const auto& test : cases) {
        if (!selected.empty() && selected != test.group) continue;
        ++executed;
        try {
            test.func();
            std::cout << "PASS " << test.group << '.' << test.name << '\n';
        } catch (const std::exception& error) {
            ++failed;
            std::cerr << "FAIL " << test.group << '.' << test.name << ": " << error.what() << '\n';
        }
    }
    if (executed == 0) {
        std::cerr << "Unknown test group " << selected << '\n';
        return 2;
    }
    std::cout << "Native extended cases: " << (executed - failed) << '/' << executed
              << " passed\n";
    return failed ? 1 : 0;
}
