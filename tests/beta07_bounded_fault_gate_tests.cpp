#include "beta_evidence.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        const TestDirectory root("dc24h-bounded-faults");
        const auto path = root.path / "results.xml";
        const std::string sha(40, 'a');
        const auto make_xml = [&](std::string_view missing = {}, std::string_view failed = {},
                                  std::string_view duration = "3.14") {
            std::string xml = "<testsuite>";
            for (const std::string name : bounded_cases) {
                if (name != missing) {
                    xml += "<testcase name=\"" + name + "\" time=\"" + std::string(duration) + "\">";
                    if (name == failed) {
                        xml += "<skipped/>";
                    }
                    xml += "</testcase>";
                }
            }
            write_private_file(path, xml + "</testsuite>");
        };
        make_xml();
        const auto report = bounded_faults(path, sha, "ubuntu-24.04");
        require(report.at("required_cases").size() == 5 && report.at("all_required_fault_cases_passed") == true &&
                report.at("production_sla_claim") == false);
        make_xml(bounded_cases.front());
        rejects([&] { bounded_faults(path, sha, "ubuntu-24.04"); });
        make_xml({}, bounded_cases[2]);
        rejects([&] { bounded_faults(path, sha, "ubuntu-24.04"); });
        make_xml({}, {}, "241");
        rejects([&] { bounded_faults(path, sha, "ubuntu-24.04"); });
        make_xml();
        rejects([&] { bounded_faults(path, sha, "debian-13"); });
    });
}
