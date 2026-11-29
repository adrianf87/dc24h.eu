# Kolejne 100 testów przeniesionych z Pythona do C++20

Gałąź `refactor/port-next-100-python-tests-to-cpp` rozszerza
`native_policy_extended_tests.cpp` ze 100 do **200 natywnych przypadków**.
Każdy przeniesiony test ma własną funkcję C++ z asercjami, a moduł
`native_policy_next_fixtures.py` wyłącznie tworzy syntetyczne dane i wywołuje
istniejące API produkcyjnych skryptów. Żadne testy nie wymagają danych Ownera,
produkcji ani realnej autoryzacji wdrożenia.

| Zastąpiony plik `tests/*.py` | Grupa C++ | Metod |
| --- | --- | ---: |
| `stage4_private_recovery_tests.py` | `private_next` | 17 |
| `beta09_artifact_evidence_tests.py` | `artifact_next` | 11 |
| `beta08_github_evidence_tests.py` | `github_next` | 7 |
| `beta07_ci_deb_tests.py` | `deb_next` | 6 |
| `beta08_fix_pass3_tests.py` | `fix_next` | 6 |
| `beta09_stage2_auth_proposal_tests.py` | `proposal_next` | 6 |
| `ipv6_loopback_support_tests.py` | `ipv6_next` | 6 |
| `remote_pilot_tests.py` | `pilot_next` | 5 |
| `stage4_perf_probe_tests.py` | `performance_next` | 5 |
| `ncdc_ports_tests.py` | `ports_next` | 5 |
| `stage1_recovery_bundle_tests.py` | `paired_next` | 4 |
| `beta06_auth_gate_tests.py` | `authentication_next` | 3 |
| `beta06_gateway_token_rotation_tests.py` | `rotation_next` | 3 |
| `beta07_offline_capture_tests.py` | `capture_next` | 3 |
| `beta08_release_candidate_gate_tests.py` | `candidate_next` | 3 |
| `beta09_stage3_recovery_tests.py` | `stage3_next` | 3 |
| `beta06_integrated_chaos_gate_tests.py` | `chaos_next` | 2 |
| `beta07_bounded_fault_gate_tests.py` | `bounded_fault_next` | 2 |
| `beta08_postrollback_state_tests.py` | `postrollback_next` | 2 |
| `beta09_stage2_cold_start_tests.py` | `cold_next` | 1 |
| **Razem: 20 plików** | **20 grup** | **100** |

Przykładowe wykonanie lokalne (bez uruchamiania usług):

```sh
g++ -std=c++20 -O2 -Wall -Wextra -Werror -pedantic \
  tests/native_policy_extended_tests.cpp -o /tmp/dc24h-native-policy
/tmp/dc24h-native-policy .
/tmp/dc24h-native-policy . private_next
```

Istniejące nazwy CTest zostały zachowane, nowe zestawy zyskały dodatkowe
rejestracje. Dwa testy `postrollback_next` korzystają ze skryptu Node/TSX,
jeśli lokalne zależności są dostępne; przy ich braku, podobnie jak poprzednio,
nie są wykonywane. Pakiety `.deb` są budowane wyłącznie w katalogu tymczasowym.

Zmiana nie obejmuje tworzenia PR, scalania z `main` ani oczekiwania na CI.
