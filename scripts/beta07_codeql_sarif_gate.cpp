// Offline CodeQL SARIF validator: emit only de-identified findings counters.
#include "ci_tool_common.hpp"

#include <iostream>
#include <set>

namespace {
using ci_tool::Json;

Json field(const Json& object, const char* key) {
    return object.is_object() && object.contains(key) ? object.at(key) : Json();
}

std::string filename_language(std::string name) {
    for (auto& ch : name) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    if (name == "cpp.sarif" || name == "cpp.sarif.json") return "cpp";
    if (name == "javascript.sarif" || name == "javascript.sarif.json" ||
        name == "javascript-typescript.sarif" || name == "javascript-typescript.sarif.json")
        return "javascript-typescript";
    return {};
}

double severity(const Json& value) {
    ci_tool::require(value.is_number() || value.is_string(), "Invalid CodeQL security severity");
    if (value.is_number()) {
        const double score = ci_tool::number(value, "Invalid CodeQL security severity");
        ci_tool::require(score <= 10, "Invalid CodeQL security severity");
        return score;
    }
    std::size_t used = 0;
    double score = 0;
    try { score = std::stod(value.get<std::string>(), &used); }
    catch (const std::exception&) { throw std::runtime_error("Invalid CodeQL security severity"); }
    ci_tool::require(used == value.get<std::string>().size() && std::isfinite(score) &&
                     score >= 0 && score <= 10, "Invalid CodeQL security severity");
    return score;
}

Json evaluate(const ci_tool::fs::path& directory) {
    std::vector<ci_tool::fs::path> files;
    for (const auto& entry : ci_tool::fs::recursive_directory_iterator(directory)) {
        if (entry.is_regular_file() && entry.path().extension() == ".sarif")
            files.push_back(entry.path());
    }
    std::sort(files.begin(), files.end());
    ci_tool::require(!files.empty(), "Missing CodeQL SARIF results");
    std::set<std::string> languages;
    int total = 0, high = 0, errors = 0;
    for (const auto& path : files) {
        const auto document = ci_tool::read_json(path);
        const auto runs = field(document, "runs");
        ci_tool::require(field(document, "version") == "2.1.0" && runs.is_array() &&
                         !runs.empty(), "Malformed CodeQL SARIF");
        for (const auto& run : runs) {
            const auto driver = field(field(run, "tool"), "driver");
            ci_tool::require(field(driver, "name") == "CodeQL", "Unexpected SARIF analyzer");
            const auto properties = field(run, "properties");
            auto language = field(properties, "semmle.formatSpecifier");
            if (language.is_null() || language == "") language = field(properties, "language");
            if (language == "cpp" || language == "javascript-typescript")
                languages.insert(language.get<std::string>());
            const auto alias = filename_language(path.filename().string());
            if (!alias.empty()) languages.insert(alias);

            std::map<std::string, Json> rules;
            const auto rule_list = field(driver, "rules");
            if (rule_list.is_array()) for (const auto& rule : rule_list) {
                const auto id = field(rule, "id");
                if (id.is_string()) rules[id.get<std::string>()] = rule;
            }
            const auto results = field(run, "results");
            if (!results.is_array()) continue;
            for (const auto& result : results) {
                ci_tool::require(result.is_object(), "Malformed CodeQL result");
                ++total;
                const auto rule_id = field(result, "ruleId");
                const Json rule = rule_id.is_string() && rules.contains(rule_id.get<std::string>()) ?
                    rules.at(rule_id.get<std::string>()) : Json::object();
                auto level = field(result, "level");
                if (level.is_null()) level = field(field(rule, "defaultConfiguration"), "level");
                if (level == "error") ++errors;
                auto score = field(field(result, "properties"), "security-severity");
                if (score.is_null()) score = field(field(rule, "properties"), "security-severity");
                if (!score.is_null() && severity(score) >= 7) ++high;
            }
        }
    }
    ci_tool::require(languages == std::set<std::string>{"cpp", "javascript-typescript"},
                     "Incomplete C++ and TypeScript CodeQL languages");
    if (high || errors) throw std::runtime_error("CodeQL blocking findings: high_security=" +
        std::to_string(high) + ", errors=" + std::to_string(errors));
    return {{"sarif_files", files.size()}, {"languages", {"cpp", "javascript-typescript"}},
            {"findings_total", total}, {"high_security", high}, {"errors", errors}};
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv, {"--input"});
        std::cout << ci_tool::compact_json(evaluate(args.at("--input"))) << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "CodeQL SARIF rejected: " << error.what() << '\n';
        return 1;
    }
}
