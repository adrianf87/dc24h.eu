#include "beta_evidence.hpp"

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Expected source directory");
        const TestDirectory root("dc24h-sarif");
        const auto sarif = [&](std::string_view language, const Json& security = nullptr,
                               std::string_view level = "warning") {
            Json rule{{"id", "x"}, {"properties", Json::object()}};
            if (!security.is_null()) {
                rule["properties"]["security-severity"] = security;
            }
            Json run{{"tool", {{"driver", {{"name", "CodeQL"}, {"rules", Json::array({rule})}}}}},
                     {"results", Json::array({Json{{"ruleId", "x"}, {"level", level}}})}};
            const auto path = root.path / (std::string(language) + ".sarif");
            write_private_file(path, Json{{"version", "2.1.0"}, {"runs", Json::array({run})}}.dump());
            return path;
        };
        require(sarif_gate({sarif("cpp"), sarif("javascript-typescript")}).at("findings_total") == 2);
        require(sarif_gate({sarif("cpp"), sarif("javascript")}).at("languages") ==
                Json::array({"cpp", "javascript-typescript"}));
        rejects([&] { sarif_gate({sarif("cpp"), sarif("untrusted")}); }, "Incomplete");
        const auto workflow = read_file(fs::path(argv[1]) / ".github/workflows/beta07-codeql.yml");
        require(workflow.find("cmake -S . -B \"$RUNNER_TEMP/beta07-codeql-build\"") != workflow.npos &&
                workflow.find("-B build/CodeQL") == workflow.npos);
        rejects([&] { sarif_gate({sarif("cpp", "8.1"), sarif("javascript-typescript")}); }, "high_security=1");
        rejects([&] { sarif_gate({sarif("cpp"), sarif("javascript-typescript", nullptr, "error")}); }, "errors=1");
        rejects([&] { sarif_gate({sarif("cpp")}); }, "Incomplete");
        for (const auto& score : Json::array({"nan", "inf", "unknown", "-1", "11", true})) {
            rejects([&] { sarif_gate({sarif("cpp", score), sarif("javascript-typescript")}); },
                    "Invalid CodeQL security severity");
        }
    });
}
