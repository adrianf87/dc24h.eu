# Next 19 process test modules: C++20 assertion migration

Branch: `refactor/port-next-100-python-tests-to-cpp`.

The test entry point and assertion evaluation are implemented in
`native_process_assertion_tests.cpp`. For security-sensitive process and
integration coverage, the real hub/SQL/Apache/TLS process setup and teardown
remain in Python under `native_process_fixtures/*_fixture.py` and are run by
`native_process_fixture_bridge.py`. This is **not** a pure-C++ rewrite of the
process orchestration. The native executable checks the observations collected
by the fixtures and rejects failed assertions, incomplete cases and unexpected
fixture errors.

| Old Python suite | Native C++ cases |
| --- | ---: |
| `account_webadmin_process_tests.py` | 1 |
| `adc_ctm_process_tests.py` | 1 |
| `adc_login_process_tests.py` | 9 |
| `adc_msg_process_tests.py` | 2 |
| `adc_process_tests.py` | 6 |
| `adc_rcm_process_tests.py` | 1 |
| `adc_res_process_tests.py` | 1 |
| `adc_sch_process_tests.py` | 2 |
| `adc_status_process_tests.py` | 4 |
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
