# Next 19 process test modules: C++20 assertion migration

Branch: `refactor/port-next-100-python-tests-to-cpp`.

Most earlier scenarios still use `native_process_assertion_tests.cpp` with
Python process orchestration under `native_process_fixtures/*_fixture.py`.
The six `adc_process_tests.py` scenarios have since been rewritten to use the
real C++ TCP fixture in `native_hub_fixture.hpp` and are registered directly
through `native_adc_process_tests.cpp`; their Python scenario file was removed.
The two `adc_msg_process_tests.py` scenarios now also run as native C++
through `native_adc_msg_process_tests.cpp`, including verified TLS connections.
The four `adc_status_process_tests.py` scenarios are fully native in
`native_adc_status_process_tests.cpp`, including TCP/TLS status, quotas and timeout checks.
The other suites remain hybrid and require a full native rewrite before their
Python scenario files can be removed.

| Old Python suite | Native C++ cases |
| --- | ---: |
| `account_webadmin_process_tests.py` | 1 |
| `adc_ctm_process_tests.py` | 1 |
| `adc_login_process_tests.py` | 9 |
| `adc_msg_process_tests.py` | 2 (standalone C++ TCP/ADCS integration) |
| `adc_process_tests.py` | 6 (standalone C++ TCP integration) |
| `adc_rcm_process_tests.py` | 1 |
| `adc_res_process_tests.py` | 1 |
| `adc_sch_process_tests.py` | 2 |
| `adc_status_process_tests.py` | 4 (standalone C++ TCP/ADCS integration) |
| `adcs_process_tests.py` | 13 |
| `adcs_reload_tests.py` | 1 |
| `anti_flood_process_tests.py` | 2 |
| `apache_https_proxy_tests.py` | 7 |
| `apache_https_tests.py` | 7 |
| `apache_remote_gateway_tests.py` | 13 |
| `api_process_tests.py` | 7 |
| `bans_process_tests.py` | 1 |
| `beta06_authenticated_api_process_tests.py` | 1 |
| `beta07_dpkg_process_tests.py` | 1 |
| **Total** | **80** |

The existing CTest names, integration isolation and timeouts are retained.
The registry now has 68 bridged cases from this set, six native TCP cases,
two native TCP/ADCS MSG cases and four native STA/QUI cases.
The two MariaDB-backed exercises use the existing database supervisor for the
SQL callback, and then verify their trace with the same native executable.
The two beta CI-only end-to-end exercises can be invoked through the native
runner with the original arguments on a suitable GitHub-hosted Ubuntu runner;
their extensive guarded setup and report-validation checks remain in the
Python fixtures.

The top-level `adc_login_process_tests.py` and `adc_process_tests.py` are now
only compatibility imports for shared helpers (`Peer`, `pair`, `counters`)
consumed by other integration test modules.

Local checks without the built hub binary:

```sh
g++ -std=c++20 -Wall -Wextra -Wpedantic -Werror \
  tests/native_process_assertion_tests.cpp -o /tmp/dc24h-native-process
/tmp/dc24h-native-process --self-test
python3 -m compileall -q tests/native_process_fixture_bridge.py tests/native_process_fixtures
python3 tests/project_checks.py
```

Full live process tests must run through CTest on a host with the compiled
hub, MariaDB, Apache and TLS dependencies available. The local compilation
check is not a claim that those integration scenarios have passed.
