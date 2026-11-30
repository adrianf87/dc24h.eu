// Fail closed on fabricated or non-comparable real authenticated API evidence.
// Ubuntu-hosted measurements use a fixed 24-request / 2-concurrent workload.
// This is a CI regression envelope, not a production throughput SLA.

#include "stage3/third_party/json.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using Json = nlohmann::json;

struct File {
    int fd;
    explicit File(int handle) : fd(handle) {}
    ~File() { if (fd >= 0) ::close(fd); }
    File(const File&) = delete;
    File& operator=(const File&) = delete;
};

void require(bool condition, std::string_view reason) {
    if (!condition) throw std::runtime_error(std::string(reason));
}

struct Options {
    std::string report, sha, image, output;
};

Options arguments(int argc, char** argv) {
    Options options;
    require(argc == 9, "Usage: beta06_auth_gate --report FILE --sha SHA --os-image IMAGE --output FILE");
    for (int i = 1; i < argc; i += 2) {
        std::string_view key(argv[i]);
        std::string* target = nullptr;
        if (key == "--report") target = &options.report;
        else if (key == "--sha") target = &options.sha;
        else if (key == "--os-image") target = &options.image;
        else if (key == "--output") target = &options.output;
        require(target != nullptr && target->empty() && argv[i + 1][0] != '\0',
                "Missing, repeated or unknown argument");
        *target = argv[i + 1];
    }
    require(!options.report.empty() && !options.sha.empty() &&
            !options.image.empty() && !options.output.empty(), "Missing required argument");
    return options;
}

std::string read_report(const std::string& path) {
    File input(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    require(input.fd >= 0, "Missing authenticated report");
    struct stat info {};
    require(::fstat(input.fd, &info) == 0 && S_ISREG(info.st_mode) &&
            info.st_size >= 0 && info.st_size <= 8192, "Missing/oversized authenticated report");

    std::array<char, 8193> buffer{};
    std::size_t used = 0;
    while (used < buffer.size()) {
        const auto amount = ::read(input.fd, buffer.data() + used, buffer.size() - used);
        if (amount < 0 && errno == EINTR) continue;
        require(amount >= 0, "Cannot read authenticated report");
        if (amount == 0) break;
        used += static_cast<std::size_t>(amount);
    }
    require(used <= 8192, "Missing/oversized authenticated report");
    return {buffer.data(), used};
}

bool valid_sha(std::string_view sha) {
    if (sha.size() != 40) return false;
    bool nonzero = false;
    for (char digit : sha) {
        if (!((digit >= '0' && digit <= '9') || (digit >= 'a' && digit <= 'f')))
            return false;
        nonzero |= digit != '0';
    }
    return nonzero;
}

bool valid_image(std::string_view image) {
    return image == "ubuntu-22.04" || image == "ubuntu-24.04" || image == "ubuntu-26.04";
}

bool integer_equals(const Json& report, const char* key, int expected) {
    const auto found = report.find(key);
    return found != report.end() && found->is_number_integer() && *found == expected;
}

bool boolean_equals(const Json& report, const char* key, bool expected) {
    const auto found = report.find(key);
    return found != report.end() && found->is_boolean() && found->get<bool>() == expected;
}

bool string_equals(const Json& report, const char* key, const std::string& expected) {
    const auto found = report.find(key);
    return found != report.end() && found->is_string() && found->get<std::string>() == expected;
}

double finite_nonnegative(const Json& report, const char* key) {
    const auto found = report.find(key);
    require(found != report.end() && found->is_number(), "Missing or fabricated timing/CPU metrics");
    const double number = found->get<double>();
    require(std::isfinite(number) && number >= 0, "Missing or fabricated timing/CPU metrics");
    return number;
}

bool positive_integer(const Json& value) {
    if (!value.is_number_integer()) return false;
    if (value.is_number_unsigned()) return value.get<std::uint64_t>() > 0;
    return value.get<std::int64_t>() > 0;
}

void check_rss(const Json& report, const char* key) {
    const auto found = report.find(key);
    require(found != report.end() && found->is_object() && found->size() == 3 &&
            found->contains("account_admin") && found->contains("gateway") &&
            found->contains("apache") &&
            positive_integer((*found)["account_admin"]) &&
            positive_integer((*found)["gateway"]) &&
            positive_integer((*found)["apache"]),
            "Incomplete or fabricated process RSS evidence");
}

Json validate(const Json& report, const std::string& sha, const std::string& image) {
    require(valid_sha(sha), "Invalid source SHA");
    require(valid_image(image) && report.is_object() &&
            integer_equals(report, "schema", 1) &&
            string_equals(report, "source_sha", sha) &&
            string_equals(report, "os_image", image) &&
            string_equals(report, "evidence", "real-account-admin-node-apache-authenticated-totp") &&
            boolean_equals(report, "maintenance_mode", true) &&
            boolean_equals(report, "hub_readonly_boundary_verified", true) &&
            boolean_equals(report, "synthetic_credentials_only", true) &&
            boolean_equals(report, "passkey_browser_flow_exercised", false) &&
            boolean_equals(report, "capacity_claim", false) &&
            boolean_equals(report, "production_sla_claim", false),
            "Unverifiable real-authenticated workload provenance");

    constexpr std::pair<const char*, int> workload[] = {
        {"requests", 24}, {"concurrency", 2}, {"max_ci_p99_ms", 2000},
        {"request_spacing_ms", 1100}, {"batch_spacing_ms", 2200},
        {"success", 24}, {"failure", 0}
    };
    for (const auto& [key, expected] : workload)
        require(integer_equals(report, key, expected), "Incomplete or changed authenticated workload");

    const auto elapsed = finite_nonnegative(report, "elapsed_seconds");
    const auto rps = finite_nonnegative(report, "successful_requests_per_second");
    const auto p50 = finite_nonnegative(report, "p50_ms");
    const auto p95 = finite_nonnegative(report, "p95_ms");
    const auto p99 = finite_nonnegative(report, "p99_ms");
    const auto max = finite_nonnegative(report, "max_ms");
    (void)finite_nonnegative(report, "cpu_mean_percent_one_core");
    require(elapsed > 0 && rps > 0 && p50 <= p95 && p95 <= p99 && p99 <= max,
            "Inconsistent successful latency/throughput evidence");
    const double expected_rps = 24.0 / elapsed;
    require(std::isfinite(expected_rps) &&
            std::fabs(rps - expected_rps) <= std::max(0.005, 0.01 * std::max(rps, expected_rps)),
            "Inconsistent successful latency/throughput evidence");

    check_rss(report, "rss_before_kib");
    check_rss(report, "rss_after_kib");
    require(p99 <= 2000, "Real authenticated API p99 regression");

    return {{"schema", 1}, {"os_image", image}, {"source_sha", sha},
            {"workload", {{"requests", 24}, {"concurrency", 2}, {"max_ci_p99_ms", 2000},
                          {"request_spacing_ms", 1100}, {"batch_spacing_ms", 2200}}},
            {"ci_regression_gate_passed", true},
            {"baseline_kind", "beta06-equivalent-real-auth-workload"},
            {"production_capacity_claim", false}};
}

void write_exclusive(const std::string& path, const std::string& content) {
    File output(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0666));
    require(output.fd >= 0, "Cannot create exclusive output file");
    std::size_t used = 0;
    while (used < content.size()) {
        const auto amount = ::write(output.fd, content.data() + used, content.size() - used);
        if (amount < 0 && errno == EINTR) continue;
        require(amount > 0, "Cannot write authenticated gate output");
        used += static_cast<std::size_t>(amount);
    }
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto options = arguments(argc, argv);
        const auto report = Json::parse(read_report(options.report));
        const auto result = validate(report, options.sha, options.image);
        write_exclusive(options.output, result.dump(2) + "\n");
        std::cout << "Validated equivalent real authenticated HTTPS workload\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Authenticated CI gate failed: " << error.what() << '\n';
        return 2;
    }
}
