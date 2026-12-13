#include "beta08_stage_evidence.hpp"
#include "beta_evidence.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        const TestDirectory tmp("beta08-stage1");
        const auto xml = tmp.path / "ctest.xml";
        const std::string sha(40, 'a');
        constexpr auto image = "ubuntu-24.04";
        const Json client{{"package", "ncdc"}, {"version", client_pins.at(image)},
                          {"package_sha256", std::string(64, 'b')}, {"executable_sha256", std::string(64, 'c')}};
        ClientStates states;
        for (const auto& [_, name] : client_capabilities) {
            states.emplace(name, "passed");
        }
        const auto previous = client_evidence(client, states, image, sha, sha);
        for (const auto& [_, names] : beta08_patch_cases) {
            for (const auto& name : names) {
                states.emplace(name, "passed");
            }
        }
        const auto test_case = [](std::string_view name, std::string_view time, std::string_view status, std::string_view child) {
            return "<testcase name=\"" + std::string(name) + "\" time=\"" + std::string(time) + "\" status=\"" +
                std::string(status) + "\">" + std::string(child) + "</testcase>";
        };
        const auto write = [&](std::string_view changed = {}, std::string_view replacement = {}, bool duplicate = false) {
            std::string result = "<testsuite>";
            for (const auto& [name, _] : states) {
                if (name != changed || duplicate) {
                    result += test_case(name, "0.1", "run", "");
                }
                if (name == changed) {
                    result += replacement;
                }
            }
            write_private_file(xml, result + "</testsuite>");
        };
        write();
        const auto result = beta08_stage1(xml, previous, sha, image);
        require(result.at("patches").size() == 4);
        for (const auto& [patch, names] : beta08_patch_cases) {
            require(result.at("patches").at(patch) == Json{{"state", "passed"}, {"tests", names}});
        }
        require(result["additional_native_clients"]["DC++"]["state"] == "not_executed" &&
                result["additional_native_clients"]["AirDC++"]["version"].is_null());
        for (const auto* name : {"adc.sch.process", "adcs.tls_security.process",
                                 "accounts.adc_authentication.process", "adc.capabilities.ncdc"}) {
            write(name);
            rejects([&] { beta08_stage1(xml, previous, sha, image); });
            write(name, test_case(name, "0.1", "notrun", ""));
            rejects([&] { beta08_stage1(xml, previous, sha, image); });
        }
        constexpr auto name = "adc.ctm.process";
        write(name, test_case(name, "0.1", "run", ""), true);
        rejects([&] { beta08_stage1(xml, previous, sha, image); }, "Duplicate CTest");
        for (const auto* invalid : {"NaN", "inf", "-1"}) {
            write(name, test_case(name, invalid, "run", ""));
            rejects([&] { beta08_stage1(xml, previous, sha, image); });
        }
        for (const auto* child : {"<failure/>", "<error/>", "<skipped/>"}) {
            write(name, test_case(name, "0.1", "run", child));
            rejects([&] { beta08_stage1(xml, previous, sha, image); });
        }
        write();
        rejects([&] { beta08_stage1(xml, previous, std::string(40, 'b'), image); }, "wrong-head");
        auto altered = previous;
        altered["client"]["executable_sha256"] = "unverified";
        rejects([&] { beta08_stage1(xml, altered, sha, image); }, "digest");
        altered = previous;
        altered["capabilities"]["DC++"] = {{"state", "passed"}, {"version", "1.0"}};
        rejects([&] { beta08_stage1(xml, altered, sha, image); }, "forged");
        altered = previous;
        altered["capabilities"].erase("AirDC++");
        rejects([&] { beta08_stage1(xml, altered, sha, image); });
    });
}
