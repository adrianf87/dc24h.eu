#pragma once

#include "beta_test_support.hpp"

#include <array>
#include <map>
#include <span>

namespace stage3 {

using namespace beta_test;

inline constexpr std::string_view repository = "adrianf87/dc24h.eu";
inline constexpr std::array images{"ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"};
inline constexpr std::array runner_groups{"offline", "two-client", "tls-fixtures", "sandbox", "stability"};
inline constexpr std::array public_groups{"ncdc", "two-client-public", "tls-public", "exposure"};
inline constexpr std::array forbidden_ports{1511, 3000, 3306, 5173, 5432, 6379, 8000, 8080, 9090};

using Descriptions = std::map<std::string, std::string>;
const std::map<std::string, Descriptions>& cases();
const Descriptions& manual_cases();
std::string now();
std::string checkout_sha();
std::string command_version(std::vector<std::string> args);
void invalidate_credentials();

struct Blocked : std::runtime_error { using std::runtime_error::runtime_error; };
struct Mismatch : std::runtime_error { using std::runtime_error::runtime_error; };

inline void expect(bool condition, std::string_view diagnostic) {
    if (!condition) {
        throw Mismatch(std::string(diagnostic));
    }
}

struct JunitCase {
    std::string name;
    std::string status;
    std::string time;
    bool failed = false;
    bool skipped = false;
};

std::map<std::string, JunitCase> read_junit(const fs::path& path, bool ctest_output);
void write_manifest(const fs::path& path, std::span<const std::string_view> files);
Json verify_bundle(const fs::path& path, std::string_view group, std::string_view image,
                   std::string_view sha, std::string_view run_id, std::string_view attempt);

class Suite {
public:
    Suite(std::string group, fs::path output, std::string sha, std::string image);

    void check(const std::string& id, const std::function<void(std::string&)>& action);
    void check(const std::string& id, const std::function<void()>& action) {
        check(id, [&](std::string&) { action(); });
    }

    void record(const std::string& id, std::string_view result, std::string_view observed,
                std::string_view expected = {}, std::string_view start = {}, std::string_view end = {});
    void finish(bool lifecycle_failed);
    bool passed() const;
    bool has_failed_case() const;

    const std::string group;
    const fs::path output;
    const std::string sha;
    const std::string image;
    Json context;

private:
    const std::string started_ = now();
    Json records_ = Json::array();
};

bool public_authorized(std::string_view group, std::string_view image, std::string_view head,
                       const std::function<std::string(const char*)>& env);
void run_public(Suite& suite);
void run_fixture(Suite& suite, const fs::path& binary, const fs::path& work);
bool report(std::string_view mode, std::string_view sha, std::string_view run_id,
            std::string_view attempt, const fs::path& input, const fs::path& output);

} // namespace stage3
