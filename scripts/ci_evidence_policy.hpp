#pragma once

// Shared C++20 primitives for offline, redacted CI evidence migration.
// Commands have fixed executable names and argument vectors; no shell is used.
#include "ci_tool_common.hpp"

#include <chrono>
#include <csignal>
#include <cstring>
#include <iomanip>
#include <limits>
#include <optional>
#include <regex>
#include <set>
#include <sstream>
#include <sys/poll.h>
#include <sys/wait.h>

#include <openssl/evp.h>

namespace ci_evidence {
using Json = ci_tool::Json;
namespace fs = ci_tool::fs;

inline Json get(const Json& object, const char* key) {
    return object.is_object() && object.contains(key) ? object.at(key) : Json();
}
inline bool boolean(const Json& object, const char* key, bool want) {
    const auto field = get(object, key);
    return field.is_boolean() && field.get<bool>() == want;
}
inline bool integer(const Json& field, std::int64_t minimum = 0) {
    return field.is_number_integer() && field.get<std::int64_t>() >= minimum;
}
inline bool numeric(const Json& field, double minimum = 0,
                    double maximum = std::numeric_limits<double>::max()) {
    return field.is_number() && std::isfinite(field.get<double>()) &&
        field.get<double>() >= minimum && field.get<double>() <= maximum;
}
inline bool exact_keys(const Json& value, std::initializer_list<const char*> names) {
    if (!value.is_object() || value.size() != names.size()) return false;
    for (const char* name : names) if (!value.contains(name)) return false;
    return true;
}
inline std::string str(const Json& value) {
    return value.is_string() ? value.get<std::string>() : "";
}
inline bool match(const Json& value, const std::regex& regex) {
    return value.is_string() && std::regex_match(value.get<std::string>(), regex);
}
inline bool hex64(const Json& value) {
    static const std::regex pattern("[0-9a-f]{64}");
    return match(value, pattern);
}
inline bool sha40(const Json& value, bool nonzero = false) {
    return value.is_string() && ci_tool::valid_sha(value.get<std::string>(), nonzero);
}
inline std::string read(const fs::path& file, std::uintmax_t max = 4 * 1024 * 1024) {
    return ci_tool::read_file(file, max);
}
inline Json read_json(const fs::path& file, std::uintmax_t max = 4 * 1024 * 1024) {
    return Json::parse(read(file, max));
}
inline std::string sha256(std::string_view input) {
    unsigned char buffer[EVP_MAX_MD_SIZE];
    unsigned int used = 0;
    ci_tool::require(EVP_Digest(input.data(), input.size(), buffer, &used,
                                EVP_sha256(), nullptr) == 1 && used == 32,
                     "Cannot calculate SHA-256 digest");
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (unsigned int i = 0; i < used; ++i) output << std::setw(2) << static_cast<unsigned>(buffer[i]);
    return output.str();
}
inline std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \n\t\r");
    if (first == std::string::npos) return {};
    const auto last = value.find_last_not_of(" \n\t\r");
    return value.substr(first, last - first + 1);
}

struct CommandResult { std::string output; int code = -1; };
inline CommandResult command(const std::vector<std::string>& args, const fs::path& directory = {},
                             int timeout_seconds = 10, std::size_t max_bytes = 1024 * 1024) {
    ci_tool::require(!args.empty(), "Missing executable");
    int pipefd[2];
    ci_tool::require(::pipe(pipefd) == 0, "Cannot allocate command pipe");
    const pid_t child = ::fork();
    if (child < 0) { ::close(pipefd[0]); ::close(pipefd[1]); throw std::runtime_error("Cannot spawn command"); }
    if (child == 0) {
        ::close(pipefd[0]);
        const int silent = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (::dup2(pipefd[1], STDOUT_FILENO) < 0 || silent < 0 ||
            ::dup2(silent, STDERR_FILENO) < 0) _exit(127);
        ::close(pipefd[1]); ::close(silent);
        if (!directory.empty() && ::chdir(directory.c_str()) != 0) _exit(127);
        std::vector<char*> argv;
        for (const auto& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
        argv.push_back(nullptr);
        ::execvp(argv[0], argv.data());
        _exit(127);
    }
    ::close(pipefd[1]);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_seconds);
    std::string output;
    bool ended = false;
    bool too_large = false;
    while (!ended && std::chrono::steady_clock::now() < deadline) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        struct pollfd fd {pipefd[0], POLLIN | POLLHUP, 0};
        const int ready = ::poll(&fd, 1, static_cast<int>(std::max<std::int64_t>(1,
            std::min<std::int64_t>(remaining, 1000))));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) continue;
        char buffer[8192];
        const auto count = ::read(pipefd[0], buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { ended = true; break; }
        if (output.size() + static_cast<std::size_t>(count) > max_bytes) { too_large = true; break; }
        output.append(buffer, static_cast<std::size_t>(count));
    }
    ::close(pipefd[0]);
    if (!ended || too_large) ::kill(child, SIGKILL);
    int status = 0;
    pid_t waited;
    do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    ci_tool::require(ended && !too_large && waited == child && WIFEXITED(status),
                     "Timed out, oversized or interrupted command");
    return {std::move(output), WEXITSTATUS(status)};
}
inline std::string git_head(const fs::path& root) {
#ifdef CI_EVIDENCE_TEST_FIXTURE
    // Only the separately compiled synthetic fixture binary can use a fake
    // checkout identity. Production CMake targets never define this macro.
    if (const char* fixture = std::getenv("CI_EVIDENCE_TEST_SHA")) {
        ci_tool::require(ci_tool::valid_sha(fixture), "Invalid synthetic fixture SHA");
        return fixture;
    }
#endif
    auto result = command({"git", "-C", root.string(), "rev-parse", "HEAD"}, {}, 10, 128);
    ci_tool::require(result.code == 0, "Cannot verify checked-out source head");
    const auto sha = trim(result.output);
    ci_tool::require(ci_tool::valid_sha(sha), "Invalid checked-out source head");
    return sha;
}
inline std::string os_release(const char* field) {
    std::istringstream stream(read("/etc/os-release", 8192));
    std::string line;
    const std::string prefix = std::string(field) + '=';
    while (std::getline(stream, line)) {
        if (!line.starts_with(prefix)) continue;
        auto value = line.substr(prefix.size());
        if (value.size() >= 2 && ((value.front() == '"' && value.back() == '"') ||
                                  (value.front() == '\'' && value.back() == '\'')))
            value = value.substr(1, value.size() - 2);
        return value;
    }
    return {};
}
inline bool hosted_ubuntu(const std::string& image) {
#ifdef CI_EVIDENCE_TEST_FIXTURE
    if (std::getenv("CI_EVIDENCE_TEST_SHA") != nullptr) return ci_tool::ubuntu_image(image);
#endif
    const auto env = [](const char* key) {
        const char* value = std::getenv(key);
        return value == nullptr ? std::string() : std::string(value);
    };
    return ci_tool::ubuntu_image(image) && env("GITHUB_ACTIONS") == "true" &&
        env("RUNNER_ENVIRONMENT") == "github-hosted" && env("RUNNER_OS") == "Linux" &&
        os_release("ID") == "ubuntu" && os_release("VERSION_ID") == image.substr(7);
}
} // namespace ci_evidence
