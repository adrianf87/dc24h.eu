#include "beta_evidence.hpp"
#include "beta06_auth_gate.hpp"

#include <expat.h>

#include <algorithm>
#include <charconv>
#include <cmath>
#include <numeric>
#include <exception>
#include <fstream>
#include <locale>
#include <regex>
#include <set>
#include <sstream>
#include <type_traits>

namespace beta_test {
namespace {

bool integer(const Json& object, std::string_view key, int expected) {
    const auto& value = member(object, key);
    return value.is_number_integer() && value == expected;
}

double decimal(const Json& value) {
    if (value.is_number()) {
        return value.get<double>();
    }
    if (value.is_string()) {
        const auto text = trim(value.get_ref<const std::string&>());
        static const std::regex syntax(R"([+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?)");
        if (std::regex_match(text, syntax)) {
            try {
                return std::stod(text);
            } catch (const std::out_of_range&) {
            }
        }
    }
    return NAN;
}

struct Case {
    enum class Outcome { passed, failed, skipped };

    std::string name;
    std::string status = "run";
    std::string time;
    bool failed = false;
    bool skipped = false;

    Outcome outcome() const {
        if (failed) {
            return Outcome::failed;
        }
        if (status == "notrun" || status == "disabled" || status == "skipped") {
            return Outcome::skipped;
        }
        if (status != "run" && status != "passed") {
            return Outcome::failed;
        }
        return skipped ? Outcome::skipped : Outcome::passed;
    }

    bool passed() const { return outcome() == Outcome::passed; }
};

struct Junit {
    XML_Parser parser;
    const std::set<std::string>* required;
    bool qualification;
    std::vector<Case> cases{};
    std::size_t depth = 0;
    std::size_t suite_depth = 0;
    std::map<std::size_t, std::size_t> active{};
    std::exception_ptr failure{};
    std::size_t transcript_depth = 0;
    std::string transcript{};
};

bool legacy_skipped(std::string_view transcript) {
    constexpr std::string_view prefix = "OK (skipped=";
    while (!transcript.empty()) {
        const auto newline = transcript.find('\n');
        auto line = transcript.substr(0, newline);
        const auto end = line.find_last_not_of(" \t\r\v\f");
        if (end != line.npos) {
            line = line.substr(0, end + 1);
        }
        if (line.starts_with(prefix) && line.ends_with(')') && line.size() > prefix.size() + 1) {
            const auto digits = line.substr(prefix.size(), line.size() - prefix.size() - 1);
            if (digits.front() != '0' && digits.find_first_not_of("0123456789") == digits.npos) {
                return true;
            }
        }
        if (newline == transcript.npos) {
            break;
        }
        transcript.remove_prefix(newline + 1);
    }
    return false;
}

void xml_start(void* data, const char* name, const char** attributes) noexcept {
    auto& xml = *static_cast<Junit*>(data);
    try {
        ++xml.depth;
        const std::string_view tag(name);
        const bool suite = tag == "testsuite" || tag == "testsuites";
        if (xml.depth == 1) {
            require(suite, "Unexpected JUnit root");
        }
        if (suite && xml.depth == xml.suite_depth + 1) {
            xml.suite_depth = xml.depth;
        }
        if (const auto parent = xml.active.find(xml.depth - 1); parent != xml.active.end()) {
            auto& item = xml.cases[parent->second];
            item.skipped |= tag == "skipped";
            item.failed |= tag == "error" || tag == "failure";
            if (xml.qualification && tag == "system-out") {
                xml.transcript_depth = xml.depth;
                xml.transcript.clear();
            }
        }
        if (tag != "testcase") {
            return;
        }
        require(xml.depth == xml.suite_depth + 1, "JUnit case is outside a test suite");
        Case item;
        for (; *attributes; attributes += 2) {
            const std::string_view key(*attributes);
            if (key == "name") {
                item.name = attributes[1];
            } else if (key == "status") {
                item.status = attributes[1];
            } else if (key == "time") {
                item.time = attributes[1];
            }
        }
        if (xml.required && !xml.required->contains(item.name)) {
            return;
        }
        xml.active.emplace(xml.depth, xml.cases.size());
        xml.cases.push_back(std::move(item));
    } catch (...) {
        xml.failure = std::current_exception();
        XML_StopParser(xml.parser, XML_FALSE);
    }
}

void xml_end(void* data, const char*) noexcept {
    auto& xml = *static_cast<Junit*>(data);
    if (xml.transcript_depth == xml.depth && xml.depth != 0) {
        try {
            auto& item = xml.cases[xml.active.at(xml.depth - 1)];
            item.skipped |= legacy_skipped(xml.transcript);
            xml.transcript.clear();
            xml.transcript_depth = 0;
        } catch (...) {
            xml.failure = std::current_exception();
            XML_StopParser(xml.parser, XML_FALSE);
        }
    }
    if (xml.suite_depth == xml.depth) {
        --xml.suite_depth;
    }
    xml.active.erase(xml.depth--);
}

void xml_text(void* data, const char* text, int length) noexcept {
    auto& xml = *static_cast<Junit*>(data);
    if (xml.transcript_depth != 0 && xml.transcript_depth == xml.depth) {
        try {
            xml.transcript.append(text, static_cast<std::size_t>(length));
        } catch (...) {
            xml.failure = std::current_exception();
            XML_StopParser(xml.parser, XML_FALSE);
        }
    }
}

void xml_doctype(void* data, const char*, const char*, const char*, int) noexcept {
    XML_StopParser(static_cast<Junit*>(data)->parser, XML_FALSE);
}

std::vector<Case> read_junit_cases(const fs::path& path, const std::set<std::string>* required, bool summary,
                                  bool qualification = false) {
    require(fs::is_regular_file(path), "Missing CTest JUnit");
    std::ifstream input(path, std::ios::binary);
    require(input.good(), "Cannot read CTest JUnit");
    std::unique_ptr<std::remove_pointer_t<XML_Parser>, decltype(&XML_ParserFree)>
        parser(XML_ParserCreateNS(nullptr, '|'), XML_ParserFree);
    require(parser != nullptr, "Cannot initialize JUnit parser");
    Junit xml{parser.get(), required, qualification};
    XML_SetUserData(parser.get(), &xml);
    XML_SetElementHandler(parser.get(), xml_start, xml_end);
    XML_SetStartDoctypeDeclHandler(parser.get(), xml_doctype);
    if (qualification) {
        XML_SetCharacterDataHandler(parser.get(), xml_text);
    }
    std::array<char, 8192> block{};
    std::size_t bytes = 0;
    do {
        input.read(block.data(), block.size());
        require(!input.bad(), "Cannot read CTest JUnit");
        bytes += static_cast<std::size_t>(input.gcount());
        require(!summary || bytes <= 10 * 1024 * 1024, "JUnit evidence exceeds the safe size limit");
        const auto result = XML_Parse(parser.get(), block.data(), static_cast<int>(input.gcount()), input.eof());
        if (xml.failure) {
            std::rethrow_exception(xml.failure);
        }
        require(result == XML_STATUS_OK, "Invalid CTest JUnit");
    } while (!input.eof());
    return std::move(xml.cases);
}

std::map<std::string, Case> junit_cases(const fs::path& path, const std::set<std::string>* required = nullptr) {
    std::map<std::string, Case> indexed;
    for (auto& item : read_junit_cases(path, required, false)) {
        const auto name = item.name;
        require(indexed.emplace(name, std::move(item)).second, "Duplicate CTest test case");
    }
    return indexed;
}

enum class DurationGroups { none, ctest, browser };

double round_report_duration(double value) {
    std::array<char, 32> buffer{};
    const auto [end, error] = std::to_chars(buffer.data(), buffer.data() + buffer.size(), value,
                                           std::chars_format::fixed, 3);
    require(error == std::errc{}, "Cannot format test duration");
    double rounded = 0;
    std::istringstream input(std::string(buffer.data(), end));
    input.imbue(std::locale::classic());
    require((input >> rounded) && input.eof(), "Cannot round test duration");
    return rounded;
}

Json suite_summary(const fs::path& path, DurationGroups mode) {
    const bool present = fs::is_regular_file(path);
    auto cases = present ? read_junit_cases(path, nullptr, true) : std::vector<Case>{};
    require(!present || !cases.empty(), "JUnit report contains no tests");
    std::size_t failed = 0, skipped = 0;
    std::map<std::string, std::vector<double>> durations;
    for (const auto& item : cases) {
        const auto outcome = item.outcome();
        failed += outcome == Case::Outcome::failed;
        skipped += outcome == Case::Outcome::skipped;
        if (mode == DurationGroups::none || (outcome == Case::Outcome::skipped && item.time.empty())) {
            continue;
        }
        const auto seconds = decimal(item.time);
        require(std::isfinite(seconds) && seconds >= 0 && seconds <= 7200, "Invalid or missing test duration");
        static const std::set<std::string_view> groups{"database", "apache2", "api", "adc", "adcs", "systemd", "remote", "beta"};
        const auto prefix = std::string_view(item.name).substr(0, item.name.find('.'));
        const auto group = mode == DurationGroups::browser ? "browser" : groups.contains(prefix) ? prefix : "other";
        durations[std::string(group)].push_back(seconds);
    }
    const auto state = !present ? "not-run" : (failed || skipped) ? "failed" : "passed";
    Json report{{"state", state}, {"tests", cases.size()}, {"failures", failed}, {"skipped", skipped}};
    if (mode == DurationGroups::none) {
        return report;
    }
    Json groups = Json::object();
    for (auto& [group, values] : durations) {
        const auto total = std::accumulate(values.begin(), values.end(), 0.0);
        std::sort(values.begin(), values.end());
        const auto percentile = [&](std::size_t percent) {
            const auto rank = (values.size() * percent + 99) / 100;
            return round_report_duration(values[rank - 1] * 1000);
        };
        groups[group] = {{"count", values.size()}, {"p50_test_ms", percentile(50)}, {"p95_test_ms", percentile(95)},
            {"p99_test_ms", percentile(99)}, {"total_test_seconds", round_report_duration(total)}};
    }
    report["groups"] = std::move(groups);
    return report;
}

} // namespace

#include "beta_evidence_junit_reports.inc"

void require_client_runner(std::string_view image, const Json& env, std::string_view version) {
    require(member(env, "GITHUB_ACTIONS") == "true" && member(env, "RUNNER_ENVIRONMENT") == "github-hosted" &&
            member(env, "RUNNER_OS") == "Linux" && ubuntu_image(image) && image.substr(7) == version,
            "External client evidence requires matching GitHub-hosted Ubuntu");
}

Json client_evidence(const Json& client, const ClientStates& states, std::string_view image,
                     std::string_view sha, std::string_view checkout) {
    require(hex_string(sha, 40) && hex_string(checkout, 40) && sha == checkout,
            "Wrong-head or invalid source SHA");
    const auto pin = client_pins.find(std::string(image));
    require(pin != client_pins.end() && member(client, "package") == "ncdc" &&
            member(client, "version") == pin->second, "Unverified client package/version identity");
    for (const auto* key : {"package_sha256", "executable_sha256"}) {
        const auto& digest = member(client, key);
        require(digest.is_string() && hex_string(digest.get_ref<const std::string&>(), 64),
                "No verified client package/executable digest");
    }
    const Json untested{{"state", "untested"}, {"reason", "no executable client fixture"}};
    Json matrix{{"DC++", untested}, {"AirDC++", untested}, {"ncdc", Json::object()}};
    for (const auto& [capability, test] : client_capabilities) {
        const auto state = states.find(test);
        require(state != states.end() && state->second == "passed", "Required real ncdc process evidence is incomplete");
        matrix["ncdc"][capability] = {{"state", state->second}, {"test", test}};
    }
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image}, {"git_checkout_head_verified", true},
            {"client", client}, {"capabilities", matrix}, {"result", "passed"},
            {"scope", "synthetic hosted Ubuntu; not third-party interoperability certification"}};
}
} // namespace beta_test
