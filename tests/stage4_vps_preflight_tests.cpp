#include "installer_test_support.hpp"

int main(int argc, char** argv) {
    using namespace installer_test;
    return run_installer_tests(argc, argv, [](const fs::path&, const char*) {
        const auto preflight = module("stage4_vps_preflight");
        const auto evaluate = preflight.attr("evaluate_listeners");
        const auto expected = call(evaluate, {R"(State Recv-Q Send-Q Local Address:Port Peer Address:Port
LISTEN 0 511 0.0.0.0:1512 0.0.0.0:*
LISTEN 0 128 127.0.0.1:4278 0.0.0.0:*
LISTEN 0 128 [::1]:7278 [::]:*
)"});
        equals(expected, dict({{"hub_adcs_1512", "PASS"}, {"no_adc_1511", "PASS"},
            {"node_4278_loopback_only", "PASS"}, {"apache_7278", "PRESENT"}}));

        const Object forbidden(R"(State Recv-Q Send-Q Local Address:Port Peer Address:Port
LISTEN 0 128 0.0.0.0:4278 0.0.0.0:*
LISTEN 0 128 [::]:1511 [::]:*
)");
        equals(call(evaluate, {forbidden}), dict({{"hub_adcs_1512", "FAIL"}, {"no_adc_1511", "FAIL"},
            {"node_4278_loopback_only", "FAIL"}, {"apache_7278", "DISABLED"}}));
        equals(call(preflight.attr("listening_port"), {forbidden, 1512}), list({}));
    });
}
