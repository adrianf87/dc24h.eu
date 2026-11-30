#pragma once

#include "ci_evidence_policy.hpp"
#include <sys/resource.h>
#include <thread>

namespace ci_fuzz_smoke {
using ci_evidence::Json;
namespace fs = ci_tool::fs;
constexpr int runs = 1024, seed = 424242, maximum_seconds = 180;
constexpr std::size_t maximum_log = 1024 * 1024;

inline void require_hosted_runner(const std::string& image, const Json& env,
                                  const std::string& os_id, const std::string& version,
                                  const std::string& sha, const std::string& checked) {
    using ci_evidence::get;
    ci_tool::require(ci_tool::valid_sha(sha) && sha == checked &&
        ci_tool::ubuntu_image(image) && os_id == "ubuntu" && version == image.substr(7) &&
        get(env, "GITHUB_ACTIONS") == "true" &&
        get(env, "RUNNER_ENVIRONMENT") == "github-hosted" &&
        get(env, "RUNNER_OS") == "Linux",
        "Only exact-head GitHub-hosted Ubuntu fuzzing is permitted");
}

inline std::int64_t classify(int code, const std::string& diagnostic,
                             double elapsed, std::int64_t requested = runs) {
    static const std::regex completed(R"(#\s*([0-9]+)\s+DONE\b)");
    static const std::regex sanitizer(R"(ERROR: (AddressSanitizer|libFuzzer)|SUMMARY:.*Sanitizer|==ABORTING==)");
    std::string last;
    for (auto it = std::sregex_iterator(diagnostic.begin(), diagnostic.end(), completed);
         it != std::sregex_iterator(); ++it) last = (*it)[1];
    ci_tool::require(code == 0 && elapsed > 0 && elapsed <= maximum_seconds &&
        !last.empty() && !std::regex_search(diagnostic, sanitizer),
        "Fuzzer incomplete timed out or sanitizer finding");
    std::int64_t observed = 0;
    try { observed = std::stoll(last); }
    catch (const std::exception&) { throw std::runtime_error("Invalid completed fuzzer run count"); }
    ci_tool::require(observed >= requested, "Fuzzer completed fewer than required runs");
    return observed;
}

struct Bounded { std::int64_t observed; double elapsed; };
inline Bounded run_bounded(const fs::path& binary, const fs::path& corpus) {
    ci_tool::require(fs::is_directory(corpus), "Missing private fuzzer seed corpus");
    std::vector<fs::path> seeds;
    for (const auto& entry : fs::directory_iterator(corpus)) {
        const auto status = entry.symlink_status();
        ci_tool::require(!fs::is_symlink(status) && fs::is_regular_file(status) &&
            entry.file_size() > 0 && entry.file_size() <= 4096,
            "Unreviewed malformed or oversized fuzzer seed corpus");
        seeds.push_back(entry.path());
    }
    ci_tool::require(!seeds.empty() && seeds.size() <= 16,
                     "Seed corpus must contain one to sixteen bounded files");
    std::sort(seeds.begin(), seeds.end());
    const auto executable = fs::canonical(binary);
    ci_tool::require(fs::is_regular_file(executable) && ::access(executable.c_str(), X_OK) == 0,
                     "Missing executable Clang/libFuzzer target");
    std::string name = "/tmp/beta08-fuzz-private-XXXXXX";
    char* path = ::mkdtemp(name.data());
    ci_tool::require(path != nullptr, "Cannot allocate private fuzz sandbox");
    const fs::path sandbox(path);
    struct Cleanup { fs::path path; ~Cleanup() { std::error_code ec; fs::remove_all(path, ec); } } cleanup{sandbox};
    fs::create_directory(sandbox / "corpus");
    for (const auto& seed_file : seeds)
        fs::copy_file(seed_file, sandbox / "corpus" / seed_file.filename(),
                      fs::copy_options::none);
    const int log = ::open((sandbox / "diagnostics").c_str(),
                           O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    ci_tool::require(log >= 0, "Cannot allocate private bounded fuzz diagnostic");
    const auto started = std::chrono::steady_clock::now();
    const pid_t child = ::fork();
    if (child < 0) { ::close(log); throw std::runtime_error("Cannot launch fuzz target"); }
    if (child == 0) {
        const struct rlimit limit{maximum_log, maximum_log};
        if (::setrlimit(RLIMIT_FSIZE, &limit) != 0) _exit(127);
        const int null = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (null < 0 || ::dup2(null, STDOUT_FILENO) < 0 ||
            ::dup2(log, STDERR_FILENO) < 0 || ::chdir(sandbox.c_str()) != 0) _exit(127);
        ::close(null);
        ::close(log);
        const std::vector<std::string> params{executable.string(), "-runs=1024", "-seed=424242",
            "-max_len=4096", "-timeout=5", "-rss_limit_mb=512",
            "-artifact_prefix=" + sandbox.string() + "/", (sandbox / "corpus").string()};
        std::vector<char*> argv;
        for (const auto& p : params) argv.push_back(const_cast<char*>(p.c_str()));
        argv.push_back(nullptr);
        ::execv(executable.c_str(), argv.data());
        _exit(127);
    }
    ::close(log);
    int status = 0;
    bool finished = false;
    const auto deadline = started + std::chrono::seconds(maximum_seconds);
    while (std::chrono::steady_clock::now() <= deadline) {
        const pid_t polled = ::waitpid(child, &status, WNOHANG);
        if (polled == child) { finished = true; break; }
        if (polled < 0 && errno != EINTR) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    if (!finished) {
        ::kill(child, SIGKILL);
        while (::waitpid(child, &status, 0) < 0 && errno == EINTR) { }
    }
    const double elapsed = std::chrono::duration<double>(
        std::chrono::steady_clock::now() - started).count();
    const auto size = fs::file_size(sandbox / "diagnostics");
    ci_tool::require(finished && WIFEXITED(status) && size < maximum_log,
                     "Timed out or unbounded fuzzer diagnostic output");
    const auto observed = classify(WEXITSTATUS(status),
        ci_evidence::read(sandbox / "diagnostics", maximum_log), elapsed);
    return {observed, elapsed};
}
inline Json report(const std::string& sha, const std::string& image,
                   const std::string& profile, Bounded measured) {
    ci_tool::require(ci_tool::valid_sha(sha) && ci_tool::ubuntu_image(image) &&
        (profile == "adc_parser" || profile == "adc_fragments"),
        "Invalid bounded fuzzer source/runner identity");
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
        {"fuzzer_profile", profile}, {"compiler", "clang-libfuzzer"},
        {"seed", seed}, {"requested_runs", runs}, {"observed_runs", measured.observed},
        {"input_max_bytes", 4096}, {"rss_limit_mib", 512},
        {"timeout_per_input_seconds", 5},
        {"elapsed_seconds", std::round(measured.elapsed * 1000) / 1000},
        {"sanitizer_findings", 0}, {"bounded_diagnostic_bytes", maximum_log},
        {"ephemeral_corpus_and_crash_artifacts", true},
        {"all_required_fuzz_checks_passed", true},
        {"raw_traces_uploaded", false}, {"production_security_certified", false}};
}
} // namespace ci_fuzz_smoke
