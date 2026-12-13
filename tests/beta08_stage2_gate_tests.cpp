#include "beta08_stage_evidence.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        const TestDirectory tmp("beta08-stage2");
        const auto xml = tmp.path / "playwright.xml";
        const std::string sha(40, 'a');
        constexpr auto image = "ubuntu-24.04";
        const Json identity{{"schema", 1}, {"source_sha", sha}, {"os_image", image}};
        auto restored = identity;
        restored.update(Json{{"evidence", "fresh-mariadb-five-store-real-reauth"}, {"production_recovery_claim", false}});
        for (const auto* flag : restore_flags) {
            restored[flag] = true;
        }
        auto auth = identity;
        auth.update(Json{{"ci_regression_gate_passed", true}, {"production_capacity_claim", false}});
        const auto browser_case = [](std::string_view name, std::string_view time = "0.2", std::string_view child = "") {
            return "<testcase name=\"" + std::string(name) + "\" time=\"" + std::string(time) + "\">" +
                std::string(child) + "</testcase>";
        };
        const auto first = browser_case(browser_cases[0]);
        const auto write = [&](const std::string& cases) {
            write_private_file(xml, "<testsuites><testsuite>" + cases + browser_case(browser_cases[1]) +
                               "</testsuite></testsuites>");
        };
        write(first);
        const auto result = beta08_stage2(restored, auth, xml, sha, image);
        require(result["ci_regression_gate_passed"] == true && result["required_browser_cases"] == 2 &&
                result["physical_authenticator_tested"] == false && result["offline_catalog_authenticity_proven"] == false &&
                result["production_recovery_claim"] == false);
        const Json restore_changes{{"source_sha", std::string(40, 'b')}, {"real_browser_webauthn_exercised", false},
            {"revoked_passkey_persisted_after_restart", nullptr}, {"production_recovery_claim", true}};
        for (const auto& [field, value] : restore_changes.items()) {
            auto damaged = restored;
            damaged[field] = value;
            rejects([&] { beta08_stage2(damaged, auth, xml, sha, image); });
        }
        const Json auth_changes{{"source_sha", std::string(40, 'b')}, {"ci_regression_gate_passed", false}};
        for (const auto& [field, value] : auth_changes.items()) {
            auto damaged = auth;
            damaged[field] = value;
            rejects([&] { beta08_stage2(restored, damaged, xml, sha, image); });
        }
        for (const auto& altered : {browser_case("unrelated"), first + first, browser_case(browser_cases[0], "NaN"),
                browser_case(browser_cases[0], "0.2", "<skipped/>"), browser_case(browser_cases[0], "0.2", "<failure/>")}) {
            write(altered);
            rejects([&] { beta08_stage2(restored, auth, xml, sha, image); });
        }
        write(first);
        rejects([&] { beta08_stage2(restored, auth, xml, std::string(39, 'a'), image); });
        rejects([&] { beta08_stage2(restored, auth, xml, sha, "debian-13"); });
    });
}
