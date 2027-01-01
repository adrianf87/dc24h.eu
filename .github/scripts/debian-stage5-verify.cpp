#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#include <sys/stat.h>

namespace {

namespace fs = std::filesystem;
using Json = nlohmann::json;
using Names = std::set<std::string>;

struct ReportSpec {
    const char* key;
    const char* mode;
    const char* scope;
};

constexpr std::array specs{
    ReportSpec{"stage1", "pilot", "stage1-infrastructure"},
    ReportSpec{"stage2-release", "release", "stage2-cpp"},
    ReportSpec{"stage2-address", "address", "stage2-cpp"},
    ReportSpec{"stage2-undefined", "undefined", "stage2-cpp"},
    ReportSpec{"stage2-thread", "thread", "stage2-cpp"},
    ReportSpec{"stage2-fuzz", "fuzz", "stage2-cpp"},
    ReportSpec{"stage3", "integration", "stage3-integration"},
    ReportSpec{"stage4", "security", "stage4-security-recovery"},
};

const Names security_checks{
    "live-systemd-sandbox", "persistent-systemd-timer", "matched-release-ctest",
    "explicit-rollback", "authenticated-https", "historical-rollback", "dpkg-rollback",
    "package-name-migration", "private-storage-faults", "webadmin-public-browser",
    "native-installer", "disposable-mariadb", "smtp-loopback",
};
const Names integration_checks{
    "npm-production-audit", "npm-full-audit", "webadmin-live-hub",
    "apache-installed-static-preview", "private-acme-renewal", "database-disabled",
};
const Names webadmin_builds{"standard", "remote", "public", "enrollment", "stage4-init"};
const Names release_skips{"beta.05.stage4.rollback"};
const Names sanitizer_skips{"beta.05.stage4.rollback", "beta.08.postrollback.state"};
const std::map<std::string, std::uint64_t> fuzz_limits{
    {"adc_parser", 32768}, {"adc_fragments", 32768}, {"api_http", 4096},
};
constexpr std::array endurance_limits{std::pair{"adc", 200}, std::pair{"adcs", 500}};
constexpr auto historical_source = "5cd7b571fd974cbb7d59d8e4478185ff819e248a";

struct Identity {
    std::string sha;
    std::string version;
    std::string run;
    std::string attempt;
    std::string digest;
};

void require(bool condition, std::string_view message) {
    if (!condition) {
        throw std::runtime_error(std::string(message));
    }
}

#include "debian-stage5-verify_report_checks.inc"

std::string sha256(std::string_view bytes) {
    constexpr std::string_view hex = "0123456789abcdef";
    std::array<unsigned char, 32> digest{};
    unsigned int length = 0;
    require(EVP_Digest(bytes.data(), bytes.size(), digest.data(), &length, EVP_sha256(), nullptr) == 1 &&
            length == digest.size(), "Cannot compute SHA-256");
    std::string result;
    result.reserve(digest.size() * 2);
    for (const auto byte : digest) {
        result += hex[byte >> 4];
        result += hex[byte & 0x0f];
    }
    return result;
}

Json collect(const fs::path& directory, const Identity& identity) {
    auto reports = Json::object();
    auto hashes = Json::object();
    for (const auto& spec : specs) {
        const auto relative = artifact_name(spec.key, identity) + "/summary.json";
        const auto raw = read_json_file(directory / relative);
        reports[spec.key] = Json::parse(raw);
        hashes[relative] = sha256(raw);
    }
    validate(reports, identity);
    return {{"schema", 1}, {"source_sha", identity.sha}, {"guest_version", identity.version},
            {"run_id", identity.run}, {"run_attempt", identity.attempt}, {"cloud_image_sha512", identity.digest},
            {"stages", {"I", "II", "III", "IV", "V"}}, {"status", "pass"},
            {"source_report_sha256", std::move(hashes)}, {"reports", std::move(reports)},
            {"production_approval", false}, {"capacity_claim", false}};
}

void write_file(const fs::path& path, std::string_view text) {
    std::ofstream output(path, std::ios::binary);
    output.write(text.data(), static_cast<std::streamsize>(text.size()));
    output.close();
    require(output.good(), "Could not write " + path.string());
}

void publish(fs::path output, const Json& summary) {
    while (output.has_relative_path() && (!output.has_filename() || output.filename() == ".")) {
        output = output.parent_path();
    }
    const auto report_path = output / "qualification.json";
    const auto hashes_path = output / "SHA256SUMS";
    const auto report = summary.dump(2, ' ', true) + '\n';
    const auto checksums = sha256(report) + "  qualification.json\n";
    if (output.has_parent_path()) {
        fs::create_directories(output.parent_path());
    }
    if (::mkdir(output.c_str(), S_IRWXU) != 0) {
        const auto error = errno;
        throw std::system_error(error, std::generic_category(), "Create qualification directory " + output.string());
    }
    try {
        write_file(report_path, report);
        write_file(hashes_path, checksums);
    } catch (...) {
        std::error_code ignored;
        fs::remove(report_path, ignored);
        fs::remove(hashes_path, ignored);
        fs::remove(output, ignored);
        throw;
    }
}

bool lower_hex(std::string_view value, std::size_t size) {
    return value.size() == size && std::ranges::all_of(value, [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

bool positive_decimal(std::string_view value) {
    return !value.empty() && value.front() != '0' && std::ranges::all_of(value, [](char c) {
        return c >= '0' && c <= '9';
    });
}

std::string image_digest(const std::string& version) {
    const auto lock = Json::parse(read_json_file(DC24H_DEBIAN_IMAGE_LOCK));
    require(count(lock, "schema") == 1, "Invalid cloud image lock schema");
    auto digest = lock.at("images").at(version).at("sha512").get<std::string>();
    require(lower_hex(digest, 128), "Invalid cloud image SHA-512");
    return digest;
}

void expect_rejected(const auto& action, std::string_view scenario) {
    try {
        action();
    } catch (const std::exception&) {
        return;
    }
    throw std::runtime_error("Gate accepted " + std::string(scenario));
}

void self_test() {
    const Identity identity{std::string(40, 'a'), "12", "123", "1", std::string(128, 'b')};
    auto reports = Json::object();
    for (const auto& spec : specs) {
        auto report = report_identity(spec, identity);
        report.update({{"guest_kernel", "test"}, {"guest_vcpus", 4}});
        reports[spec.key] = std::move(report);
    }
    const Json ctest = {{"registered", 305}, {"passed", 305}, {"skipped", Json::array()}, {"failed", 0}};
    const Json node = {{"tests", 4}, {"pass", 4}, {"skipped", 0}, {"fail", 0}, {"cancelled", 0}, {"todo", 0}};
    const Json browser = {{"expected", 1}, {"unexpected", 0}, {"flaky", 0}, {"skipped", 0}};
    reports["stage1"].update({{"native_build", true}, {"systemd_pid1", true}});
    for (const auto* key : {"stage2-release", "stage2-address", "stage2-undefined", "stage2-thread"}) {
        reports[key].update(ctest);
    }
    reports["stage2-thread"].update({{"registered", 13}, {"passed", 13}});
    auto fuzz = Json::array();
    for (const auto& [profile, size] : fuzz_limits) {
        fuzz.push_back({{"profile", profile}, {"seed", 424242}, {"runs", 1024},
                        {"input_max_bytes", size}, {"rss_limit_mib", 512}});
    }
    reports["stage2-fuzz"]["fuzz"] = std::move(fuzz);
    reports["stage3"].update({{"release_ctest", ctest}, {"node_tests", node}, {"playwright", browser},
                              {"node_version", "v24.0.0"}, {"passed_checks", integration_checks},
                              {"webadmin_builds", webadmin_builds}});
    auto endurance = Json::object();
    for (const auto& [profile, max_p99] : endurance_limits) {
        endurance[profile] = {{"windows", 3}, {"requests", 96}, {"failures", 0}, {"max_ci_p99_ms", max_p99},
                              {"min_ci_rps", 3.2}, {"max_ci_rss_growth_kib", 32768}, {"observed_max_p99_ms", 10},
                              {"observed_min_rps", 8}, {"observed_rss_growth_kib", 0}};
    }
    const Json stage5 = {{"ncdc_certificate_pins", true}, {"capacity_claim", false}, {"production_approval", false},
                         {"node_boundary", node}, {"browser", browser}, {"endurance", std::move(endurance)}};
    reports["stage4"].update({{"passed_checks", security_checks}, {"historical_source_sha", historical_source},
                              {"storage_faults", node}, {"stage5", stage5}});
    validate(reports, identity);

    auto bullseye = identity;
    bullseye.version = "11";
    bullseye.digest = image_digest(bullseye.version);
    auto bullseye_reports = reports;
    for (const auto& spec : specs) {
        bullseye_reports[spec.key].update(report_identity(spec, bullseye));
    }
    expect_rejected([&] { validate(bullseye_reports, bullseye); }, "missing Bullseye tool versions");
    bullseye_reports["stage1"]["tools"] = {{"glibc", "glibc 2.31"}, {"cmake", "cmake version 3.31.11"},
        {"compiler", "Debian clang version 19.1.7"}, {"openssl", "OpenSSL 3.5.10"}};
    validate(bullseye_reports, bullseye);

    struct Mutation { const char* report; const char* field; Json value; };
    for (const auto& [key, field, value] : std::array{
             Mutation{"stage1", "source_sha", std::string(40, '0')},
             Mutation{"stage1", "guest_vcpus", -1},
             Mutation{"stage2-release", "run_attempt", "2"},
             Mutation{"stage2-address", "failed", 1},
             Mutation{"stage2-undefined", "cloud_image_sha512", std::string(128, 'c')},
             Mutation{"stage2-thread", "skipped", Json::array({"unexpected"})},
             Mutation{"stage2-fuzz", "fuzz", Json::array()},
             Mutation{"stage3", "passed_checks", Json::array()},
             Mutation{"stage4", "stage5", Json::object()},
         }) {
        auto invalid = reports;
        invalid[key][field] = value;
        expect_rejected([&] { validate(invalid, identity); }, std::string(key) + '.' + field);
    }
    for (const auto& [key, field] : {std::pair{"stage3", "passed_checks"}, {"stage3", "webadmin_builds"},
                                   {"stage4", "passed_checks"}}) {
        auto invalid = reports;
        auto& list = invalid[key][field];
        const auto repeated = list.front();
        list.push_back(repeated);
        expect_rejected([&] { validate(invalid, identity); }, "duplicate in " + std::string(key) + '.' + field);
    }

    auto pattern = (fs::temp_directory_path() / "debian-stage5-XXXXXX").string();
    require(::mkdtemp(pattern.data()) != nullptr, "Could not create self-test directory");
    const struct FixtureDirectory {
        fs::path path;
        ~FixtureDirectory() {
            std::error_code ignored;
            fs::remove_all(path, ignored);
        }
    } fixture{pattern};
    expect_rejected([&] { collect(fixture.path, identity); }, "missing artifacts");
    const auto input = fixture.path / "evidence";
    for (const auto& spec : specs) {
        const auto directory = input / artifact_name(spec.key, identity);
        fs::create_directories(directory);
        write_file(directory / "summary.json", reports.at(spec.key).dump());
    }
    const auto summary = collect(input, identity);
    require(summary.at("reports") == reports && summary.at("source_report_sha256").size() == specs.size(),
            "Incorrect collected evidence");
    const auto output = fixture.path / "final";
    publish(output, summary);
    expect_rejected([&] { publish(output, summary); }, "an existing output directory");
    std::cout << "PASS Stage V verifier positive and negative regression cases\n";
}

constexpr auto usage = "Usage: debian_stage5_verify --input DIR --output DIR --sha SHA --version 11|12|13 --run ID --attempt ID\n"
                       "       debian_stage5_verify --self-test\n";

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--self-test") {
            self_test();
            return 0;
        }
        if (argc == 2 && (std::string_view(argv[1]) == "--help" || std::string_view(argv[1]) == "-h")) {
            std::cout << usage;
            return 0;
        }
        require(argc == 13, usage);
        std::map<std::string_view, std::string> options;
        for (int i = 1; i < argc; i += 2) {
            require(options.emplace(argv[i], argv[i + 1]).second, "Duplicate argument");
        }
        for (const auto* flag : {"--input", "--output", "--sha", "--version", "--run", "--attempt"}) {
            require(options.contains(flag) && !options.at(flag).empty(), "Missing argument " + std::string(flag));
        }
        Identity identity{options.at("--sha"), options.at("--version"), options.at("--run"), options.at("--attempt"), {}};
        require(lower_hex(identity.sha, 40) && identity.sha != std::string(40, '0') &&
                (identity.version == "11" || identity.version == "12" || identity.version == "13") &&
                positive_decimal(identity.run) &&
                positive_decimal(identity.attempt), "Invalid identity");
        identity.digest = image_digest(identity.version);
        publish(options.at("--output"), collect(options.at("--input"), identity));
        std::cout << "PASS Debian " << identity.version << " isolated Stage I–V qualification at " << identity.sha << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Stage V verification failed: " << error.what() << '\n';
        return 2;
    }
}
