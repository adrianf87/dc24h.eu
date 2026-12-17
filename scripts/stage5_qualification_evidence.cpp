#include "beta_evidence.hpp"

#include <fstream>
#include <regex>

namespace {
using namespace beta_test;
using Suites = std::vector<std::pair<std::string, QualificationCases>>;
const std::map<std::string, std::string> outcomes{{"success", "PASS"}, {"failure", "FAIL"},
    {"skipped", "SKIP"}, {"cancelled", "NOT TESTED"}};
constexpr auto usage = "Usage: stage5_qualification_evidence --sha SHA --output DIRECTORY "
    "[--junit SUITE=PATH] [--check CHECK=OUTCOME] ...";

std::string xml_attribute(std::string_view value) {
    std::string escaped;
    for (char c : value) {
        switch (c) {
            case '&': escaped += "&amp;"; break;
            case '<': escaped += "&lt;"; break;
            case '>': escaped += "&gt;"; break;
            case '"': escaped += "&quot;"; break;
            default: escaped += c;
        }
    }
    return escaped;
}

int export_evidence(const fs::path& output, const std::string& sha, const Suites& suites) {
    fs::create_directories(output);
    std::ofstream xml, log, summary_file;
    for (auto* stream : {&xml, &log, &summary_file}) {
        stream->exceptions(std::ios::failbit | std::ios::badbit);
    }
    xml.open(output / "qualification.xml");
    log.open(output / "qualification.log");
    summary_file.open(output / "qualification.json");
    xml << "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<testsuites>\n";
    log << "Source SHA " << sha << '\n';
    nlohmann::ordered_json empty_counts = {{"PASS", 0}, {"FAIL", 0}, {"SKIP", 0}, {"NOT TESTED", 0}};
    auto totals = empty_counts;
    nlohmann::ordered_json summary{{"schema", 1}, {"source_sha", sha},
                                  {"suites", nlohmann::ordered_json::object()}};
    for (const auto& [suite, cases] : suites) {
        auto counts = empty_counts;
        for (const auto& [name, status] : cases) {
            counts[status] = counts[status].get<unsigned>() + 1;
            totals[status] = totals[status].get<unsigned>() + 1;
        }
        summary["suites"][suite] = counts;
        xml << "  <testsuite name=\"" << suite << "\" tests=\"" << cases.size()
            << "\" failures=\"" << counts["FAIL"] << "\" errors=\"0\" skipped=\""
            << counts["SKIP"].get<unsigned>() + counts["NOT TESTED"].get<unsigned>()
            << "\">\n    <properties>\n      <property name=\"source_sha\" value=\""
            << sha << "\" />\n    </properties>\n";
        for (const auto& [name, status] : cases) {
            xml << "    <testcase name=\"" << xml_attribute(name) << "\" classname=\"" << suite << '"';
            if (status == "PASS") {
                xml << " />\n";
            } else {
                xml << ">\n      ";
                if (status == "FAIL") {
                    xml << "<failure message=\"Test failed. Raw transcript omitted.\" />";
                } else {
                    xml << "<skipped message=\"" << status << "\" />";
                }
                xml << "\n    </testcase>\n";
            }
            log << status << ' ' << suite << " / " << name << '\n';
        }
        xml << "  </testsuite>\n";
    }
    xml << "</testsuites>\n";
    summary["totals"] = totals;
    summary_file << summary.dump(2) << '\n';
    xml.close();
    log.close();
    summary_file.close();
    for (const auto& [status, count] : totals.items()) {
        std::cout << status << ' ' << count << '\n';
    }
    return totals["FAIL"] != 0 || totals["NOT TESTED"] != 0 || totals["SKIP"] != 0 ? 1 : 0;
}
} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << usage << '\n';
        return 0;
    }
    std::string sha;
    fs::path output;
    Suites suites;
    std::set<std::string> names;
    try {
        static const std::regex identifier(R"([a-z][a-z0-9_.-]{0,63})");
        require(argc % 2 == 1, "Missing option value");
        for (int i = 1; i < argc; i += 2) {
            const std::string_view option(argv[i]);
            const std::string_view value(argv[i + 1]);
            require(!value.empty() && !value.starts_with("--"), "Missing option value");
            if (option == "--sha" && sha.empty()) {
                sha = value;
            } else if (option == "--output" && output.empty()) {
                output = value;
            } else {
                require(option == "--junit" || option == "--check", "Invalid option");
                const auto equals = value.find('=');
                const std::string name(value.substr(0, equals));
                require(equals != value.npos && equals + 1 < value.size() && std::regex_match(name, identifier) &&
                        names.insert(name).second, "Invalid or repeated suite/check");
                const std::string detail(value.substr(equals + 1));
                if (option == "--check") {
                    require(outcomes.contains(detail), "Unknown check outcome");
                    suites.emplace_back(name, QualificationCases{{name, outcomes.at(detail)}});
                } else {
                    suites.emplace_back(name, qualification_junit(detail));
                }
            }
        }
        require(std::regex_match(sha, std::regex("[a-f0-9]{40}")) && !output.empty() && !suites.empty(),
                "Expected a lowercase source SHA, an output directory and at least one suite/check");
    } catch (const std::exception& error) {
        std::cerr << usage << '\n' << error.what() << '\n';
        return 2;
    }
    int result = 1;
    return test_main([&] { result = export_evidence(output, sha, suites); }) == 0 ? result : 1;
}
