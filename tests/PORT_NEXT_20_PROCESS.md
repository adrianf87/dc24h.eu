# Twenty more Python process suites: native C++20 assertions

Branch: `refactor/port-next-100-python-tests-to-cpp`. No pull request.

Except for the systemd evidence test (now replaced with
`native_beta09_systemd_tests.cpp`), six ADC parser scenarios (now in
`native_adc_process_tests.cpp`) and two MSG transport scenarios (now in
`native_adc_msg_process_tests.cpp`) and four STA/QUI scenarios (now in
`native_adc_status_process_tests.cpp`), the original Python scenarios remain under
`native_process_fixtures/*_fixture.py` to orchestrate disposable processes,
socket interactions, MariaDB, TLS and service scaffolding. Their unittest
assertions are collected by `native_process_fixture_bridge.py` and checked by
the C++20 executable `native_process_assertion_tests.cpp`. Those remaining
process suites are **not yet standalone C++ rewrites**.

| Migrated source suite | C++ cases |
| --- | ---: |
| `adc_authentication_process_tests.py` | 13 |
| `adc_close_process_tests.py` | 4 |
| `beta09_systemd_cpp_service_tests.py` | 1 (standalone C++ runner, 9 native checks) |
| `chat_configuration_process_tests.py` | 3 |
| `chat_logging_process_tests.py` | 3 |
| `chat_process_tests.py` | 1 |
| `chat_validation_process_tests.py` | 1 |
| `client_capabilities_process_tests.py` | 1 |
| `configuration_policy_process_tests.py` | 3 |
| `configuration_process_tests.py` | 12 |
| `connection_routing_process_tests.py` | 1 |
| `connection_security_process_tests.py` | 3 |
| `hub_messages_process_tests.py` | 1 |
| `inf_updates_process_tests.py` | 1 |
| `logging_process_tests.py` | 8 |
| `message_flags_process_tests.py` | 1 |
| `message_routing_process_tests.py` | 1 |
| `negotiation_process_tests.py` | 5 |
| `nick_manager_process_tests.py` | 2 |
| `presence_flood_process_tests.py` | 1 |
| **Additional cases** | **66** |

Including the 80 historical cases from `PORT_NEXT_19_PROCESS.md`, there are
**133 bridged cases** left in the shared runner. Six ADC parser cases use a
standalone native TCP suite, two MSG cases and four STA/QUI cases use native TCP/ADCS, and the
historical systemd case is implemented as nine native assertions in its own
C++ test.

The ADC authentication suite still runs under the disposable database
supervisor, now by invoking the C++ binary. The account-management path
selects only the real-ncdc password-rejection case, while the dedicated ADC
authentication path runs all 13 cases. A minimal
`adc_authentication_process_tests.py` import shim remains for the archived
Stage I qualification script, which relies on `Client`, `Hub` and `Peer`.

All other CTest process registrations preserve their existing names and
timeouts; the systemd evidence test now additionally has its own CTest entry.

## Checks performed without a built hub

```sh
g++ -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror \
  tests/native_process_assertion_tests.cpp -o /tmp/dc24h-native-process
/tmp/dc24h-native-process --self-test
g++ -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror \
  tests/native_beta09_systemd_tests.cpp -o /tmp/dc24h-native-beta09
/tmp/dc24h-native-beta09 "$PWD"
python3 -m compileall -q tests/native_process_fixture_bridge.py tests/native_process_fixtures
python3 tests/project_checks.py
```

Live network, database and Apache integrations require a compiled hub and
their corresponding CTest dependencies. These local checks alone do not
attest that live integration cases pass.
