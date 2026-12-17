#include "preflight.hpp"
#include "process_test_support.hpp"

#include <iostream>

int main() {
    using dc24h::stage4::evaluate_listeners;
    using process_test::require;
    using nlohmann::json;
    try {
        require(evaluate_listeners(R"(State Recv-Q Send-Q Local Address:Port Peer Address:Port
LISTEN 0 511 0.0.0.0:1512 0.0.0.0:*
LISTEN 0 128 127.0.0.1:4278 0.0.0.0:*
LISTEN 0 128 [::1]:7278 [::]:*
)") == json{{"hub_adcs_1512", "PASS"}, {"no_adc_1511", "PASS"},
            {"node_4278_loopback_only", "PASS"}, {"apache_7278", "PRESENT"}}, "Unexpected approved listener report");
        require(evaluate_listeners(R"(State Recv-Q Send-Q Local Address:Port Peer Address:Port
LISTEN 0 128 0.0.0.0:4278 0.0.0.0:*
LISTEN 0 128 [::]:1511 [::]:*
)") == json{{"hub_adcs_1512", "FAIL"}, {"no_adc_1511", "FAIL"},
            {"node_4278_loopback_only", "FAIL"}, {"apache_7278", "DISABLED"}}, "Unexpected forbidden listener report");
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
