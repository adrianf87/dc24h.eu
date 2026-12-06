# Beta 0.7.x — Fix Pass 1: przegląd interoperacyjności ADC/ADCS (0.7.1–0.7.4)

**Status: poprawka i testy lokalne zakończone; końcowe CI na nowym SHA jeszcze niezweryfikowane. NO-GO dla merge i wdrożenia.** Dotyczy wyłącznie Etapu I, wspólnej gałęzi `beta-0.7.x-stage-full`, roboczego [PR #239](https://github.com/adrianf87/dc24h.eu-high-starter/pull/239) i [zadania #238](https://github.com/adrianf87/dc24h.eu-high-starter/issues/238). Następne Fix Pass 2–5 wymagają osobnych poleceń.

## Naprawiona niezgodność pochodzenia dowodów

Skrypt `scripts/beta07_client_evidence.py` wcześniej przyjmował prawidłowo zapisany 40-znakowy SHA bez porównania z rzeczywistym `git rev-parse HEAD`. Nie sprawdzał też bezpośrednio, czy zadeklarowany obraz Ubuntu odpowiada obrazowi uruchomionego hostowanego runnera. Lokalnie dostarczony lub nieaktualny JUnit i dowolny SHA mogły dać pozornie poprawne pochodzenie niezależnego klienta mimo wymogu rzeczywiście zaliczonego CTest.

Jeszcze przed odczytem pakietu klienta lub JUnit kolektor wymaga rzeczywistego git rev-parse HEAD równego wejściowemu SHA. Czysty ewaluator raportu także odrzuca niezgodny/fikcyjny SHA checkout. Obecnie przed oceną JUnit i ncdc wymagane są: **ten sam SHA wejściowy i HEAD**, GitHub Actions, `RUNNER_ENVIRONMENT=github-hosted`, Linux i dopasowany Ubuntu 22.04/24.04/26.04. Nowe testy odrzucają zły SHA, prywatnie zarządzany runner, błędny system (w tym VERSION_ID), brakujące/błędne digesty pakietu oraz niekompletne/niepoprawne przypadki JUnit. To kontrola spójności w środowisku CI, a **nie** samodzielne kryptograficzne uwierzytelnienie API GitHub. Owner musi porównać prawdziwe ID i wyniki zadań oraz pochodzenie raportów.

## Cztery sprawdzone patche

| Patch | Przegląd i wynik | Pozostałe ograniczenia |
| --- | --- | --- |
| **0.7.1** | Weryfikacja manifestu ncdc, wersji z apt, sum SHA-256 pakietu i pliku, `dpkg --verify` oraz 25 prawdziwych przypadków CTest. **Naprawiono powiązanie SHA i obrazu Ubuntu** | Tylko ncdc jest uruchamiany. DC++ i AirDC++ pozostają `untested` |
| **0.7.2** | SUP/SID/INF, CID/PID, Unicode, hasło, odrzucenie spoofingu, powtórzonego SUP i ramek przed logowaniem | Bez potwierdzenia zgodności wszystkich klientów innych producentów |
| **0.7.3** | SCH/RES/TTH, CTM/RCM, aktywny/pasywny transfer, odmowy, limity i kolizje portów | Testy ncdc korzystają z izolowanego loopback IPv4; osobne testy procesu obejmują odpowiednie ścieżki IPv6 |
| **0.7.4** | Weryfikacja nazwy hosta i zaufania TLS 1.2/1.3, odrzucenie starych certyfikatów, błędnego klucza, słabego szyfru i downgrade | P2P ncdc z certyfikatem testowym nie dowodzi publicznej zgodności z CA/hostname |

### Rejestr sprawdzonych źródeł i regresji

| Patch | Pliki i przypadki | Rozstrzygnięcie |
| --- | --- | --- |
| 0.7.1 | `beta07_client_evidence.py`, `beta07_client_evidence_tests.py`; przypięty SHA-256 pakietu Ubuntu ncdc, SHA zainstalowanego binarium, dpkg --verify, 25 CTest | JUnit powstaje lokalnie w CTest; autentyczność zewnętrznego Actions wymaga korelacji run/job/artifact przez Ownera |
| 0.7.2 | `ncdc_login_test.py`, `ncdc_negotiation_test.py`, `adc_login_process_tests.py`; `adc.ncdc`, `adcs.ncdc`, `accounts.adc_authentication.process`; SUP/SID/INF, PID/CID, Unicode, MFA/hasło, spoofing, duplikaty i odmowa przed auth | Zachowano przypadki pozytywne i negatywne, nie potwierdzono nowej wady protokołu; dowód ograniczony do ncdc i C++ |
| 0.7.3 | `ncdc_login_test.py`, `ncdc_ports.py`, `ncdc_ports_tests.py`; TTH/FSCH/SCH/RES, CTM/RCM, active/passive, token scope, kolizja portów, odmowy gości, reconnect i rate limits | Zachowano regresje realnego ncdc/C++; active/UDP bind tylko IPv4 loopback, inne process tests obejmują właściwe IPv6; bez twierdzeń o równoważności lub niewspieranych funkcjach |
| 0.7.4 | `tls_security_process_tests.py`, `tls_support.py`, ncdc ADCS CTest; TLS 1.2/1.3, błędny host, wygasły certyfikat, zły klucz, stare zaufanie, legacy cipher i rotacja | Zachowano walidację po stronie klienta; bez rozluźnienia polityki. Syntetyczny P2P certyfikat nie dowodzi publicznego wdrożenia CA/hostname między klientami |

## Kontrola przed decyzją Ownera

Poprzedni SHA `abdd0d27665523a69bfd134e2cdc7998a942c092` miał zielone przebiegi [C++/WebAdmin](https://github.com/adrianf87/dc24h.eu-high-starter/actions/runs/45449048235), [Ubuntu VM](https://github.com/adrianf87/dc24h.eu-high-starter/actions/runs/45449048397) i [CodeQL](https://github.com/adrianf87/dc24h.eu-high-starter/actions/runs/45449048232). **Nie oznacza to przejścia CI na commicie Fix Pass 1.** Wymagana pozostaje kompletna macierz GitHub-hosted Ubuntu 22.04/24.04/26.04 (C++, WebAdmin, Chromium, CodeQL, ASan/UBSan, systemd, ADC/ADCS/TLS, MariaDB, pięć prywatnych plików, jednorazowy dpkg, trzy profile transportowe benchmarku i pomiary) na identycznym końcowym SHA. Wszystkie wymagane zadania i zatwierdzone zanonimizowane artefakty muszą być związane z SHA po poprawce. Pending, skipped, failed lub niezgodność blokują odbiór.

Nie zmieniono serwera produkcyjnego, polityki połączeń, schematu MariaDB v11, praw C++ ani konfiguracji operatora. Pomiary CI nie są gwarancją wydajności Debian/Xeon. Nie oznaczaj PR jako ready ani Fix Pass jako odebranego po samym uruchomieniu CI. Nie wykonuj merge, wdrożenia ani aktywacji operatora bez późniejszej, wyraźnej zgody. Po wypchnięciu poprawki zapisz faktyczny zdalny SHA w przekazaniu PR i zakończ pracę **bez czekania na wyniki CI**.

[Oryginał EN/US](../us/BETA_0.7_FIX_PASS_1.md).
