// Redacted Stage V JUnit/check export. Never writes raw test transcripts.
#include "ci_tool_common.hpp"

#include <iostream>
#include <regex>
#include <set>

namespace {
using ci_tool::Json;
namespace fs = ci_tool::fs;
using Case = std::pair<std::string, std::string>;

constexpr std::array statuses{"PASS", "FAIL", "SKIP", "NOT TESTED"};

bool valid_identifier(const std::string& text) {
    static const std::regex pattern("[a-z][a-z0-9_.-]{0,63}");
    return std::regex_match(text, pattern);
}

std::string clean_name(const std::string& name, std::size_t number) {
    static const std::regex safe("[a-zA-Z0-9][a-zA-Z0-9 _.,():'/+\\-]{0,179}");
    static const std::regex sensitive("\\b(?:[a-fA-F0-9]{24,}|[0-9]{8})\\b");
    if (std::regex_match(name, safe) && !std::regex_search(name, sensitive)) return name;
    return "case " + std::to_string(number);
}

bool transcript_skipped(const ci_tool::XmlDocument& doc, std::size_t index) {
    static const std::regex skipped("(^|\\n)OK \\(skipped=[1-9][0-9]*\\)[ \\t\\r]*(\\n|$)");
    for (const auto child : doc.nodes[index].children) {
        if (doc.nodes[child].tag == "system-out" &&
            std::regex_search(doc.nodes[child].text, skipped)) return true;
    }
    return false;
}

std::vector<Case> junit_cases(const fs::path& path) {
    if (!fs::is_regular_file(path)) return {{"report", "NOT TESTED"}};
    try {
        ci_tool::XmlDocument doc(ci_tool::read_file(path, 10 * 1024 * 1024));
        const auto cases = doc.cases();
        std::vector<Case> result;
        for (std::size_t i = 0; i < cases.size(); ++i) {
            const auto index = cases[i];
            const auto& node = doc.nodes[index];
            const auto it = node.attrs.find("name");
            const std::string name = clean_name(it == node.attrs.end() ? "" : it->second, i + 1);
            auto status = "PASS";
            if (doc.child_tag(index, "failure") || doc.child_tag(index, "error")) status = "FAIL";
            else if (doc.child_tag(index, "skipped") ||
                     (node.attrs.contains("status") && node.attrs.at("status") == "notrun") ||
                     transcript_skipped(doc, index)) status = "SKIP";
            result.emplace_back(name, status);
        }
        return result;
    } catch (const std::exception&) {
        return {{"invalid JUnit report", "FAIL"}};
    }
}

std::string xml_escape(std::string_view data) {
    std::string escaped;
    for (const char ch : data) {
        switch (ch) {
        case '&': escaped += "&amp;"; break;
        case '<': escaped += "&lt;"; break;
        case '>': escaped += "&gt;"; break;
        case '\'': escaped += "&apos;"; break;
        case '"': escaped += "&quot;"; break;
        default: escaped += ch;
        }
    }
    return escaped;
}

void write_text_exclusive(const fs::path& path, const std::string& content) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    ci_tool::require(fd >= 0, "Cannot create exclusive Stage V output");
    struct Closer { int fd; ~Closer() { ::close(fd); } } closer{fd};
    std::size_t offset = 0;
    while (offset < content.size()) {
        const auto written = ::write(fd, content.data() + offset, content.size() - offset);
        if (written < 0 && errno == EINTR) continue;
        ci_tool::require(written > 0, "Cannot write Stage V output");
        offset += static_cast<std::size_t>(written);
    }
}

bool export_results(const fs::path& output, const std::string& sha,
                    const std::vector<std::pair<std::string, std::vector<Case>>>& suites) {
    fs::create_directories(output);
    for (const char* name : {"qualification.xml", "qualification.json", "qualification.log"})
        ci_tool::require(!fs::exists(output / name), "Stage V output already exists");
    Json summary{{"schema", 1}, {"source_sha", sha}, {"suites", Json::object()},
                 {"totals", Json::object()}};
    std::map<std::string, std::size_t> totals;
    std::string xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<testsuites>\n";
    std::string log = "Source SHA " + sha + "\n";
    for (const auto& [suite, cases] : suites) {
        std::map<std::string, std::size_t> counts;
        for (const auto& [name, status] : cases) { ++counts[status]; ++totals[status]; }
        Json suite_counts = Json::object();
        for (const char* status : statuses) suite_counts[status] = counts[status];
        summary["suites"][suite] = suite_counts;
        xml += "  <testsuite name=\"" + xml_escape(suite) + "\" tests=\"" +
            std::to_string(cases.size()) + "\" failures=\"" +
            std::to_string(counts["FAIL"]) + "\" errors=\"0\" skipped=\"" +
            std::to_string(counts["SKIP"] + counts["NOT TESTED"]) + "\">\n";
        xml += "    <properties><property name=\"source_sha\" value=\"" + sha +
               "\" /></properties>\n";
        for (const auto& [name, status] : cases) {
            xml += "    <testcase name=\"" + xml_escape(name) + "\" classname=\"" +
                   xml_escape(suite) + "\">";
            if (status == "FAIL") xml += "<failure message=\"Test failed. Raw transcript omitted.\" />";
            if (status == "SKIP" || status == "NOT TESTED")
                xml += "<skipped message=\"" + status + "\" />";
            xml += "</testcase>\n";
            log += status + " " + suite + " / " + name + "\n";
        }
        xml += "  </testsuite>\n";
    }
    xml += "</testsuites>\n";
    for (const char* status : statuses) {
        summary["totals"][status] = totals[status];
        std::cout << status << ' ' << totals[status] << '\n';
    }
    ci_tool::write_exclusive(output / "qualification.json", summary);
    write_text_exclusive(output / "qualification.xml", xml);
    write_text_exclusive(output / "qualification.log", log);
    return totals["FAIL"] || totals["NOT TESTED"] || totals["SKIP"];
}
} // namespace

int main(int argc, char** argv) {
    try {
        std::string sha, destination;
        std::vector<std::pair<std::string, std::vector<Case>>> suites;
        std::set<std::string> names;
        ci_tool::require(argc > 1 && argc % 2 == 1, "Invalid Stage V arguments");
        for (int i = 1; i < argc; i += 2) {
            const std::string option = argv[i], value = argv[i + 1];
            ci_tool::require(!value.empty(), "Empty Stage V argument");
            if (option == "--sha") {
                ci_tool::require(sha.empty(), "Duplicate source SHA");
                sha = value;
            } else if (option == "--output") {
                ci_tool::require(destination.empty(), "Duplicate destination");
                destination = value;
            } else if (option == "--junit" || option == "--check") {
                const auto equals = value.find('=');
                ci_tool::require(equals != std::string::npos && equals + 1 < value.size(),
                                 "Invalid suite/check");
                const auto name = value.substr(0, equals), detail = value.substr(equals + 1);
                ci_tool::require(valid_identifier(name) && names.insert(name).second,
                                 "Invalid or repeated suite/check");
                if (option == "--junit") suites.emplace_back(name, junit_cases(detail));
                else {
                    std::string result;
                    if (detail == "success") result = "PASS";
                    else if (detail == "failure") result = "FAIL";
                    else if (detail == "skipped") result = "SKIP";
                    else if (detail == "cancelled") result = "NOT TESTED";
                    else throw std::runtime_error("Unknown check outcome");
                    suites.push_back({name, {{name, result}}});
                }
            } else throw std::runtime_error("Unknown Stage V argument");
        }
        ci_tool::require(ci_tool::valid_sha(sha) && !destination.empty() && !suites.empty(),
                         "Missing SHA, destination or suite");
        return export_results(destination, sha, suites) ? 1 : 0;
    } catch (const std::exception&) {
        std::cerr << "Stage V qualification evidence refused; raw data suppressed\n";
        return 2;
    }
}
