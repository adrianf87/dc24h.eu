#include "beta_evidence.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        constexpr auto image = "ubuntu-24.04";
        const std::string sha(40, '1');
        ClientStates states;
        for (const auto& [_, name] : client_capabilities) {
            states[name] = "passed";
        }
        const Json client{{"package", "ncdc"}, {"version", client_pins.at(image)},
                          {"package_sha256", std::string(64, 'a')}, {"executable_sha256", std::string(64, 'b')}};
        const auto report = client_evidence(client, states, image, sha, sha);
        require(report.at("result") == "passed" && report.at("git_checkout_head_verified") == true);
        const auto& caps = report.at("capabilities");
        for (const auto* key : {"adcs_ctm", "adc_adcs_registered_password", "adc_capability_negotiation",
                                "adcs_capability_negotiation", "adc_ctm_tls_peer", "adcs_ctm_tls_peer",
                                "adc_rcm_tls_peer", "adcs_rcm_tls_peer"}) {
            require(caps.at("ncdc").at(key).at("state") == "passed");
        }
        for (const auto* name : {"DC++", "AirDC++"}) {
            require(caps.at(name).at("state") == "untested");
        }
        for (const std::string value : {"", "failed", "skipped"}) {
            auto altered = states;
            if (value.empty()) {
                altered.erase("adc.ncdc");
            } else {
                altered["adc.ncdc"] = value;
            }
            rejects([&] { client_evidence(client, altered, image, sha, sha); }, "incomplete");
        }
        rejects([&] { client_evidence(client, states, image, "foo", sha); }, "source SHA");
        for (const auto& value : {std::string(40, '2'), std::string{}, std::string("not-a-sha")}) {
            rejects([&] { client_evidence(client, states, image, sha, value); }, "source SHA");
        }
        for (const auto& [key, value] : std::map<std::string, std::string>{
                {"package_sha256", "unverified"}, {"executable_sha256", ""}, {"version", "0.0.0"}}) {
            auto altered = client;
            altered[key] = value;
            rejects([&] { client_evidence(altered, states, image, sha, sha); },
                    key == "version" ? "identity" : "digest");
        }
        const Json hosted{{"GITHUB_ACTIONS", "true"}, {"RUNNER_ENVIRONMENT", "github-hosted"}, {"RUNNER_OS", "Linux"}};
        require_client_runner(image, hosted, "24.04");
        for (const auto& [key, value] : std::map<std::string, std::string>{
                {"RUNNER_ENVIRONMENT", "self-hosted"}, {"GITHUB_ACTIONS", "false"}, {"RUNNER_OS", "Windows"}}) {
            auto altered = hosted;
            altered[key] = value;
            rejects([&] { require_client_runner(image, altered, "24.04"); }, "GitHub-hosted Ubuntu");
        }
        rejects([&] { require_client_runner(image, hosted, "22.04"); });
        rejects([&] { require_client_runner("ubuntu-20.04", hosted, "20.04"); });
        const TestDirectory root("dc24h-client-evidence");
        const auto junit = root.path / "results.xml";
        write_private_file(junit, R"(<testsuite><testcase name="adc.ncdc" time="0.3"/><testcase name="adcs.ncdc" time="0.1"><skipped/></testcase></testsuite>)");
        const auto results = client_tests(junit);
        require(results.at("adc.ncdc") == "passed" && results.at("adcs.ncdc") == "failed");
        write_private_file(junit, R"(<testsuite><testcase name="adc.ncdc"/><testcase name="adc.ncdc"/></testsuite>)");
        rejects([&] { client_tests(junit); }, "Duplicate");
        for (const std::string attrs : {R"(status="notrun" time="0")", R"(time="nan")", R"(time="inf")",
                                        R"(time="-1")", R"(time="invalid")"}) {
            write_private_file(junit, "<testsuite><testcase name=\"adc.ncdc\" " + attrs + "/></testsuite>");
            require(client_tests(junit).at("adc.ncdc") == "failed");
        }
    });
}
