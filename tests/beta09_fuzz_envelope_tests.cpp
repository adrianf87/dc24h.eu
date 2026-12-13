#include "beta09_fuzz_envelope.hpp"

#include <limits>

using namespace beta_test;

int main() {
    return test_main([] {
        const std::string sha(40, 'a');
        const auto fixture = [&](std::string_view image) {
            Json records = Json::object();
            for (const auto* name : fuzz_profiles) {
                records[name] = smoke_report(image, sha, name, smoke_input_limit(name), smoke_runs, 10.5);
            }
            return records;
        };
        for (const auto* image : {"ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"}) {
            const auto result = fuzz_envelope(sha, image, fixture(image));
            require(result["os_image"] == image && result["required_runs"] == 2048 &&
                    result["independent_production_security_certification"] == false);
        }
        constexpr auto image = "ubuntu-22.04";
        auto missing = fixture(image);
        missing.erase("adc_fragments");
        rejects([&] { fuzz_envelope(sha, image, missing); });
        const Json fragment_changes = Json::array({
            Json{{"source_sha", std::string(40, 'b')}}, Json{{"os_image", "ubuntu-24.04"}},
            Json{{"os_image", "debian-13"}}, Json{{"fuzzer_profile", "adc_parser"}},
            Json{{"observed_runs", 1023}}, Json{{"input_max_bytes", 4096}}
        });
        for (const auto& change : fragment_changes) {
            auto records = fixture(image);
            records["adc_fragments"].update(change);
            rejects([&] { fuzz_envelope(sha, image, records); });
        }
        const Json parser_changes{{"sanitizer_findings", 1}, {"elapsed_seconds", std::numeric_limits<double>::quiet_NaN()},
                                  {"bounded_diagnostic_bytes", 0}, {"raw_traces_uploaded", true}};
        for (const auto& [field, value] : parser_changes.items()) {
            auto records = fixture(image);
            records["adc_parser"][field] = value;
            rejects([&] { fuzz_envelope(sha, image, records); });
        }
    });
}
