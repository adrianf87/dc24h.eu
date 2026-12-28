#include "beta_fuzz_smoke.hpp"

#include <cerrno>
#include <charconv>
#include <cmath>
#include <csignal>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace beta_test {
namespace {
std::string read_exact(int fd, std::size_t size, std::string_view refusal) {
    std::string contents(size, '\0');
    std::size_t offset = 0;
    while (offset < size) {
        const auto count = ::pread(fd, contents.data() + offset, size - offset, static_cast<off_t>(offset));
        if (count < 0 && errno == EINTR) {
            continue;
        }
        require(count > 0, refusal);
        offset += static_cast<std::size_t>(count);
    }
    return contents;
}

void copy_smoke_corpus(const fs::path& corpus, const fs::path& destination, std::size_t input_limit) {
    constexpr auto refusal = "Unreviewed or oversized fuzzer seed corpus";
    constexpr int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    Fd directory(::open("/", flags));
    require(directory.get() >= 0, refusal);
    for (const auto& part : fs::absolute(corpus).relative_path()) {
        if (!part.empty()) {
            directory = Fd(::openat(directory.get(), part.c_str(), flags));
            require(directory.get() >= 0, refusal);
        }
    }
    const auto pinned = fs::path("/proc/self/fd") / std::to_string(directory.get());
    std::size_t seeds = 0;
    for (const auto& entry : fs::directory_iterator(pinned)) {
        require(++seeds <= 16, refusal);
        const auto name = entry.path().filename();
        const Fd seed(::openat(directory.get(), name.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
        struct stat before{};
        require(::fstat(seed.get(), &before) == 0 && S_ISREG(before.st_mode) && before.st_size > 0 &&
                static_cast<std::uintmax_t>(before.st_size) <= input_limit, refusal);
        const auto contents = read_exact(seed.get(), static_cast<std::size_t>(before.st_size), refusal);
        struct stat after{};
        require(::fstat(seed.get(), &after) == 0 && after.st_size == before.st_size &&
                after.st_ctim.tv_sec == before.st_ctim.tv_sec && after.st_ctim.tv_nsec == before.st_ctim.tv_nsec, refusal);
        write_private_file(destination / name, contents);
    }
    require(seeds > 0, refusal);
}
} // namespace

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
    constexpr std::string_view whitespace = " \t\r";
    int observed = 0;
    for (std::size_t offset = 0; offset < log.size();) {
        const auto newline = log.find('\n', offset);
        const auto line = log.substr(offset, newline == log.npos ? log.size() - offset : newline - offset);
        const auto summary = line.find("SUMMARY:");
        require(summary == line.npos || line.find("Sanitizer", summary + 8) == line.npos, refusal);
        offset += line.size() + 1;
        if (!line.starts_with('#')) {
            continue;
        }
        int count = 0;
        const auto parsed = std::from_chars(line.data() + 1, line.data() + line.size(), count);
        const auto end = static_cast<std::size_t>(parsed.ptr - line.data());
        const auto done = line.find_first_not_of(whitespace, end);
        if (done == line.npos || done == end || !line.substr(done).starts_with("DONE")) {
            continue;
        }
        const auto after_done = done + 4;
        if (after_done < line.size() && whitespace.find(line[after_done]) == whitespace.npos) {
            continue;
        }
        require(parsed.ec == std::errc{} && count == smoke_runs && observed == 0, "Invalid smoke run count");
        observed = count;
    }
    require(observed == smoke_runs, refusal);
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
    const auto binary = fs::canonical(executable);
    const auto limiter = tool("prlimit");
    require(fs::is_regular_file(binary) && !tool(binary.string()).empty() && !limiter.empty(),
            "Missing bounded smoke executable");
    const TestDirectory sandbox("dc24h-smoke");
    const auto copy = sandbox.path / "corpus";
    fs::create_directory(copy);
    copy_smoke_corpus(corpus, copy, input_limit);
    const auto output = sandbox.path / "diagnostics";
    const Fd null(::open("/dev/null", O_RDWR | O_CLOEXEC));
    const Fd log(::open(output.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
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
    struct stat diagnostic{};
    require(::fstat(log.get(), &diagnostic) == 0 && diagnostic.st_size >= 0 &&
            static_cast<std::uintmax_t>(diagnostic.st_size) < smoke_log_limit, "Unbounded fuzzer diagnostic output");
    const auto contents = read_exact(log.get(), static_cast<std::size_t>(diagnostic.st_size), "Truncated fuzzer diagnostic");
    return {completed_smoke_runs(status, contents, elapsed), elapsed};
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
