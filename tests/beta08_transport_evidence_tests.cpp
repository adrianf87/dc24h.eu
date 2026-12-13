#include "beta08_stage_evidence.hpp"
#include "beta_qualification.hpp"

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Expected transport sample fixture");
        const auto input = Json::parse(read_file(argv[1]));
        const auto adc = input.at(0).dump(), https = input.at(1).dump();
        const std::string sha(40, 'a'), lock(64, 'b');
        constexpr auto image = "ubuntu-24.04";
        const auto summary = ubuntu_performance(sha, image, input[0], input[1]);
        const auto result = beta08_transport(sha, image, adc, https, summary, "13.3.0", "v22.14.0", lock);
        require(result["profiles"] == summary["profiles"] && result["cross_protocol_throughput_equivalent"] == false &&
                result["production_sla_or_capacity_claim"] == false && result["adc_window_input_sha256"] == sha256(adc) &&
                result["https_window_input_sha256"] == sha256(https));
        auto changed = summary;
        changed["profiles"]["adc"]["min_success_rps"] = 121.0;
        rejects([&] { beta08_transport(sha, image, adc, https, changed, "13.3.0", "v22.14.0", lock); });
        rejects([&] { beta08_transport(sha, image, adc, https, summary, "unknown compiler", "v22.14.0", lock); });
        rejects([&] { beta08_transport(sha, image, adc, https, summary, "13.3.0", "v22.14.0", "wrong"); });
        auto faulty = input.at(1);
        faulty["beta07_three_windows"][0]["failure"] = 1;
        rejects([&] { beta08_transport(sha, image, adc, faulty.dump(), summary, "13.3.0", "v22.14.0", lock); });
    });
}
