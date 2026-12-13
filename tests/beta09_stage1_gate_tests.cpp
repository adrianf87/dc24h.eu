#include "beta09_stage_evidence.hpp"
#include "beta08_stage_evidence.hpp"
#include "beta_evidence.hpp"
#include "beta_qualification_fixtures.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        const TestDirectory directory("beta09-stage1");
        const auto junit = directory.path / "ctest.xml";
        ClientStates states;
        for (const auto& [_, name] : client_capabilities) {
            states.emplace(name, "passed");
        }
        const Json package{{"package", "ncdc"}, {"version", client_pins.at(fixture_image)},
                           {"package_sha256", std::string(64, 'a')}, {"executable_sha256", std::string(64, 'b')}};
        const auto ncdc = client_evidence(package, states, fixture_image, fixture_sha, fixture_sha);
        for (const auto* patches : {&beta08_patch_cases, &beta09_patch_cases}) {
            for (const auto& [_, names] : *patches) {
                for (const auto& name : names) {
                    states.emplace(name, "passed");
                }
            }
        }
        const auto test_case = [](std::string_view name, std::string_view time, std::string_view child) {
            return "<testcase name=\"" + std::string(name) + "\" status=\"run\" time=\"" +
                std::string(time) + "\">" + std::string(child) + "</testcase>";
        };
        const auto write = [&](std::string_view changed = {}, std::string_view replacement = {}, bool duplicate = false) {
            std::string xml = "<testsuite>";
            for (const auto& [name, _] : states) {
                xml += name == changed ? replacement : test_case(name, "0.12", "");
                if (name == changed && duplicate) {
                    xml += test_case(name, "0.12", "");
                }
            }
            write_private_file(junit, xml + "</testsuite>");
        };
        const auto evaluate = [&] { return beta09_stage1(junit, ncdc, fixture_sha, fixture_image); };
        write();
        const auto result = evaluate();
        require(result.at("patches").size() == beta09_patch_cases.size() && result.at("stage1_complete") == false &&
                result.at("result") == "partial_evidence_only");
        for (const auto& [patch, names] : beta09_patch_cases) {
            require(result.at("patches").at(patch).at("tests") == names);
        }
        const auto& candidates = result.at("additional_clients");
        require(candidates.at("DC++").at("state") == "not_executed" &&
                candidates.at("AirDC++").at("state") == "not_executed" &&
                candidates.at("EiskaltDC++").at("state") == "candidate_only");
        for (const auto* name : {"adc.res.process", "adc.rcm.process", "adcs.tls_security.process"}) {
            write(name);
            rejects(evaluate);
        }
        constexpr auto name = "adc.res.process";
        for (const auto* child : {"<failure/>", "<error/>", "<skipped/>"}) {
            write(name, test_case(name, "0.12", child));
            rejects(evaluate);
        }
        for (const auto* time : {"nan", "inf", "-1"}) {
            write(name, test_case(name, time, ""));
            rejects(evaluate);
        }
        write(name, test_case(name, "0.12", ""), true);
        rejects(evaluate, "Duplicate");
        write();
        rejects([&] { beta09_stage1(junit, ncdc, other_sha, fixture_image); });
        auto forged = ncdc;
        forged["capabilities"]["AirDC++"] = {{"state", "passed"}, {"version", "3.0"}};
        rejects([&] { beta09_stage1(junit, forged, fixture_sha, fixture_image); }, "forged");
        forged = ncdc;
        forged["client"]["package_sha256"] = "unauthenticated";
        rejects([&] { beta09_stage1(junit, forged, fixture_sha, fixture_image); }, "digest");
    });
}
