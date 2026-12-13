#include "beta_fuzz_smoke.hpp"

#include <charconv>
#include <cctype>
#include <cmath>
#include <csignal>
#include <fcntl.h>
#include <unistd.h>

namespace beta_test {
void verify_smoke_runner(std::string_view image, std::string_view sha, std::string_view head,
                         const Json& env, const Json& host) {
    require(ubuntu_image(image) && member(env, "GITHUB_ACTIONS") == "true" &&
            member(env, "RUNNER_ENVIRONMENT") == "github-hosted" && member(env, "RUNNER_OS") == "Linux" &&
            member(host, "ID") == "ubuntu" && member(host, "VERSION_ID") == image.substr(7) &&
            hex_string(sha, 40) && sha == head, "Only approved exact-head GitHub-hosted Ubuntu");
}

int completed_smoke_runs(int status, const std::string& diagnostic, double elapsed) {
    constexpr auto refusal = "Fuzzer incomplete, timed out or sanitizer finding";
    require(status == 0 && elapsed > 0 && elapsed <= smoke_timeout.count(), refusal);
    for (const auto* marker : {"ERROR: AddressSanitizer", "ERROR: libFuzzer", "runtime error:", "==ABORTING=="}) {
        require(diagnostic.find(marker) == std::string::npos, refusal);
    }
    const std::string_view log(diagnostic);
    constexpr std::string_view whitespace = " \t\r\n\v\f";
    int observed = 0;
    for (std::size_t offset = 0; offset < log.size();) {
        const auto newline = log.find('\n', offset);
        const auto line = log.substr(offset, newline == log.npos ? log.size() - offset : newline - offset);
        const auto summary = line.find("SUMMARY:");
        require(summary == line.npos || line.find("Sanitizer", summary + 8) == line.npos, refusal);
        offset += line.size() + 1;
    }
    for (auto mark = log.find('#'); mark != log.npos; mark = log.find('#', mark + 1)) {
        const auto start = log.find_first_not_of(whitespace, mark + 1);
        if (start == log.npos || log[start] < '0' || log[start] > '9') {
            continue;
        }
        int count = 0;
        const auto parsed = std::from_chars(log.data() + start, log.data() + log.size(), count);
        const auto end = static_cast<std::size_t>(parsed.ptr - log.data());
        const auto done = log.find_first_not_of(whitespace, end);
        if (done == log.npos || done == end || !log.substr(done).starts_with("DONE")) {
            continue;
        }
        const auto after_done = done + 4;
        if (after_done < log.size() &&
            (std::isalnum(static_cast<unsigned char>(log[after_done])) || log[after_done] == '_')) {
            continue;
        }
        require(parsed.ec == std::errc{}, "Invalid smoke run count");
        observed = count;
    }
    require(observed >= smoke_runs, refusal);
    return observed;
}

std::size_t smoke_input_limit(std::string_view profile) {
    if (profile == "api_http") {
        return 4096;
    }
    require(profile == "adc_parser" || profile == "adc_fragments", "Unknown smoke profile");
    return 32768;
}

std::pair<int, double> bounded_smoke(const fs::path& executable, const fs::path& corpus, std::size_t input_limit) {
    std::vector<fs::path> seeds;
    for (const auto& entry : fs::directory_iterator(corpus)) {
        require(fs::is_regular_file(entry.symlink_status()) && entry.file_size() > 0 && entry.file_size() <= input_limit,
                "Unreviewed or oversized fuzzer seed corpus");
        seeds.push_back(entry.path());
        require(seeds.size() <= 16, "Unreviewed or oversized fuzzer seed corpus");
    }
    require(!seeds.empty(), "Unreviewed or oversized fuzzer seed corpus");
    const auto binary = fs::canonical(executable);
    const auto limiter = tool("prlimit");
    require(fs::is_regular_file(binary) && !tool(binary.string()).empty() && !limiter.empty(),
            "Missing bounded smoke executable");
    const TestDirectory sandbox("dc24h-smoke");
    const auto copy = sandbox.path / "corpus";
    fs::create_directory(copy);
    for (const auto& seed : seeds) {
        fs::copy_file(seed, copy / seed.filename());
    }
    const auto output = sandbox.path / "diagnostics";
    const Fd null(::open("/dev/null", O_RDWR | O_CLOEXEC));
    const Fd log(::open(output.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    require(null.get() >= 0 && log.get() >= 0, "Cannot open private smoke diagnostic");
    const auto started = std::chrono::steady_clock::now();
    Child child({"/usr/bin/env", "-C", sandbox.path.string(), limiter, "--fsize=" + std::to_string(smoke_log_limit),
                 "--", binary.string(), "-runs=" + std::to_string(smoke_runs), "-seed=" + std::to_string(smoke_seed),
                 "-max_len=" + std::to_string(input_limit), "-timeout=5", "-rss_limit_mb=512",
                 "-artifact_prefix=" + sandbox.path.string() + '/', copy.string()},
                null.get(), null.get(), log.get(), {}, true);
    int status = 0;
    try {
        status = child.wait(smoke_timeout, "Bounded smoke process");
    } catch (const std::runtime_error&) {
        ::kill(-child.pid(), SIGKILL);
        throw;
    }
    const auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
    require(fs::file_size(output) < smoke_log_limit, "Unbounded fuzzer diagnostic output");
    return {completed_smoke_runs(status, read_file(output), elapsed), elapsed};
}

Json smoke_report(std::string_view image, std::string_view sha, std::string_view profile,
                  std::size_t input_limit, int runs, double elapsed) {
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image}, {"fuzzer_profile", profile},
            {"compiler", "clang-libfuzzer"}, {"seed", smoke_seed}, {"requested_runs", smoke_runs},
            {"observed_runs", runs}, {"input_max_bytes", input_limit}, {"rss_limit_mib", 512},
            {"timeout_per_input_seconds", 5}, {"elapsed_seconds", std::round(elapsed * 1000) / 1000},
            {"sanitizer_findings", 0}, {"bounded_diagnostic_bytes", smoke_log_limit},
            {"ephemeral_corpus_and_crash_artifacts", true}, {"all_required_fuzz_checks_passed", true},
            {"raw_traces_uploaded", false}, {"production_security_certified", false}};
}
} // namespace beta_test
