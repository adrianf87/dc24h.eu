#include "beta09_stage_evidence.hpp"
#include "beta08_stage_evidence.hpp"
#include "beta_evidence.hpp"
#include "beta_qualification_fixtures.hpp"

#include <limits>

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Expected transport windows fixture");
        const auto raw = Json::parse(read_file(argv[1]));
        const auto& adc = raw.at(0);
        const auto& https = raw.at(1);
        const std::string lock(64, 'b');
        const auto summary = ubuntu_performance(fixture_sha, fixture_image, adc, https);
        const auto transport = beta08_transport(fixture_sha, fixture_image, adc.dump(), https.dump(),
                                               summary, "13.3.0", "v22.14.0", lock);
        const Json identity{{"schema", 1}, {"source_sha", fixture_sha}, {"os_image", fixture_image}};
        auto faults = identity;
        faults.update(Json{{"required_cases", bounded_cases}, {"all_required_fault_cases_passed", true},
                           {"production_sla_claim", false}});
        for (const auto* test : bounded_cases) {
            faults["case_seconds"][test] = 1.0;
        }
        auto provenance = identity;
        provenance.update(Json{{"runner_environment", "github-hosted"}, {"compiler_version", "13.3.0"},
            {"node_version", "v22.14.0"}, {"npm_lock_sha256", lock}, {"apt_repository_snapshot_immutable", false},
            {"fully_reproducible_os_build", false}, {"apt_full_installed_inventory_sha256", std::string(64, 'c')}});
        for (const auto* name : required_apt) {
            provenance["selected_public_apt_versions"][name] = "1.0";
        }
        const auto evaluate = [&](const Json& measurements, const Json& locked, const Json& fault, const Json& os) {
            return beta09_security_envelope(fixture_sha, fixture_image, measurements, https, locked, fault, os);
        };
        const auto result = evaluate(adc, transport, faults, provenance);
        require(result.at("windows_per_transport") == 3 && result.at("bounded_fault_case_count") == 5 &&
                result.at("profiles") == summary.at("profiles") &&
                result.at("across_protocol_capacity_equivalence") == false &&
                result.at("production_sla_or_capacity_approved") == false);
        auto changed = transport;
        changed["profiles"]["adc"]["max_observed_p99_ms"] = 999;
        rejects([&] { evaluate(adc, changed, faults, provenance); }, "transport profile");
        changed = adc;
        changed["windows"]["adcs"][0]["successful_requests_per_second"] = 999;
        rejects([&] { evaluate(changed, transport, faults, provenance); });
        changed = adc;
        changed["windows"]["adc"][0]["p50_ms"] = std::numeric_limits<double>::quiet_NaN();
        rejects([&] { evaluate(changed, transport, faults, provenance); });
        for (const auto time : {241.0, std::numeric_limits<double>::quiet_NaN()}) {
            changed = faults;
            changed["case_seconds"][bounded_cases.front()] = time;
            rejects([&] { evaluate(adc, transport, changed, provenance); }, "fault duration");
        }
        const Json invalid_provenance{{"source_sha", other_sha}, {"compiler_version", "14.0.0"},
            {"npm_lock_sha256", std::string(64, 'd')}, {"fully_reproducible_os_build", true}};
        for (const auto& [key, value] : invalid_provenance.items()) {
            changed = provenance;
            changed[key] = value;
            rejects([&] { evaluate(adc, transport, faults, changed); });
        }
    });
}
