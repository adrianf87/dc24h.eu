# Beta-0.8.1–0.8.4 — Etap I, interoperacyjność ADC/ADCS

Zadanie [#240](https://github.com/adrianf87/dc24h.eu-high-starter/issues/240), wspólna gałąź `beta-0.8.x-stage-full`. Bazą jest chroniony `main` o SHA `20eae07ada1645e7caa11e0b1c3cd0d7c15b8a1f`.

Etap I obejmuje wyłącznie cztery patche, bez wdrożenia produkcyjnego, publikacji pakietu i przechodzenia do Etapu II. Po wypchnięciu zmian oraz uruchomieniu CI **nie czekamy na wyniki**. Weryfikacja i odbiór wymagają osobnej decyzji właściciela.

| Patch | Zakres |
| --- | --- |
| **0.8.1** | Przypięte wersje i skróty SHA-256 rzeczywiście uruchamianego klienta `ncdc`, dodatkowa bramka odrzucająca niepełne dowody. DC++/AirDC++: **nieprzetestowane**, dopóki nie ma wersji, binariów i faktycznych uruchomień. |
| **0.8.2** | SUP/SID/INF, hasło GPA/PAS, role oraz test odmowy dostępu po zatrzymaniu huba, odebraniu statusu konta w odizolowanej MariaDB i ponownym starcie. |
| **0.8.3** | Wyszukiwanie TTH, odpowiedź, przejścia aktywny/pasywny, CTM/RCM, odmowy nieprawidłowego odbiorcy i kontynuacja po błędzie. |
| **0.8.4** | TLS 1.2/1.3, zmiana certyfikatu po restarcie, odmowa dla starego zaufania i próby nieszyfrowanego połączenia z ADCS. |

## Niezmienna baza, granice i szczegóły regresji

Jeden draft PR do chronionego main dla wszystkich pięciu etapów i pięciu późniejszych Fix Passów. Baza po zakończonym PR #239 beta-0.7; osobno zapisać head i merge-base. Bez zmian zachowania beta-0.7, C++20 jako autorytet hasła i roli ADC/ADCS, MariaDB schema v11, pięć prywatnych magazynów Node, loopback gateway i granice MFA. W etapie I nie ma zgody na przeglądarkę, odzyskanie sześciu komponentów, pakowanie ani etapy II–V.

| Patch | Szczegółowe testy i wymagania |
| --- | --- |
| 0.8.1 | `beta_evidence beta08-stage1` łączy przypięty ncdc .deb i hash binarium z matrycą czterech patchy oraz ścisłym inwentarzem not_executed. `tests/beta08_stage1_gate_tests.cpp` odrzuca wrong head, błędne digesty, brakujące/podwójne/pominięte/nonfinite testy i sfałszowane DC++/AirDC++. Wymagane faktyczne CTest i zweryfikowany pakiet konkretnej wersji ncdc. |
| 0.8.2 | `AuthenticationTests.test_beta08_revocation_is_enforced_after_controlled_hub_restart` wyłącza konto fixture w izolowanej MariaDB, zatrzymuje hub C++, zamyka sesję, sprawdza odmowy świeżych ADC i ADCS oraz odzyskanie po jawnej reaktywacji/restarcie. Zachowane realne GPA/PAS ncdc, SUP/SID/INF/Unicode i błędne pre-auth. |
| 0.8.3 | `SchProcessTests.test_beta08_search_reply_to_peer_connection_survives_bad_active_mode` łączy kierowane TTH SCH/RES z odmową pasywnego CTM, poprawnym przejściem TCP capability, kierowanym CTM i odmową nieznanego SID w ADC/ADCS. Wymagane testy tokenów i limitów, brak obejścia tożsamości lub trybu transportu, zanonimizowane logi/status i odzyskanie po odmowie. |
| 0.8.4 | `TlsSecurityProcessTests.test_beta08_certificate_cutover_blocks_stale_trust_and_plaintext_on_both_versions` wymienia generacje jednorazowych certyfikatów przy kontrolowanym restarcie, odrzuca stare CA dla TLS 1.2/1.3, przyjmuje nowe i odrzuca plaintext na ADCS-only. Nadal obowiązują zły host, wygasły leaf, legacy cipher i błędny klucz. Bez publicznego nasłuchu lub fikcyjnego zaufania klienta. |

## Zmiana uprawnień i unieważnianie sesji

Statusy i uprawnienia w C++ są migawką pobieraną podczas startu. **Sama modyfikacja konta w bazie nie jest obietnicą natychmiastowego odebrania dostępu**. W przyszłej, osobno zatwierdzonej procedurze operator powinien: (1) sprawdzić tożsamość i uprawnienia do zmiany, (2) zaplanować przerwę i bezpiecznie zatrzymać hub, (3) dokonać zmiany zatwierdzonym mechanizmem, (4) uruchomić hub, (5) potwierdzić rozłączenie starych sesji i odmowę nowego logowania, (6) zachować redagowany wynik i przygotować plan powrotu. To opis kroków, **nie polecenie wykonania na produkcji**.

Test korzysta wyłącznie z odizolowanej instancji MariaDB uruchamianej przez CI, a następnie przywraca stan fikcyjnego konta. Nie dotyka bazy, użytkowników ani usług produkcyjnych.

## Warunki odbioru

- Wszystkie wymagane testy procesu C++, `ncdc`, WebAdmin, TLS i bezpieczeństwa muszą przejść na tym samym SHA na GitHub-hosted Ubuntu 22.04, 24.04 i 26.04.
- Nowy raport `beta08-stage1-interoperability.json` musi odrzucać testy pominięte, nieuruchomione, błędne, podwójne, wyniki ze złego commita oraz fikcyjne dowody innych klientów.
- Bez Debian 12/13, prywatnych runnerów, Xeona D-1521, fizycznych urządzeń i gwarancji wydajności produkcyjnej.
- Po rozpoczęciu CI zakończyć pracę. Wynik **pending nie oznacza akceptacji**; odrębnie następuje Fix Pass 1 i dalsze etapy.

Workflow `build.yml` wykonuje CTest procesu dla każdego head matrycy Ubuntu Debug/Release, zachowuje beta07-client-capabilities.json z hashami APT-index/pakietu/binarium oraz wynikami. beta_evidence beta08-stage1 weryfikuje każdy obowiązkowy JUnit (odrzuca także nonfinite), wiąże raport ncdc z SHA i obrazem, tworzy zanonimizowany beta08-stage1-interoperability.json. Brak lub błąd obowiązkowego testu uniemożliwia odbiór. Nadal obowiązują CodeQL, ASan/UBSan, WebAdmin i Ubuntu VM. Historyczne identyfikatory beta-0.7.20 pozostają celowo bez zmian; metadane kandydata dopiero w beta-0.8.20.

Rotacja TLS prywatna/jednorazowa nie automatyzuje produkcyjnego ACME, odnowienia bez nadzoru ani rotacji wielowęzłowej. IPv6/NAT i transfer ograniczone do jawnie testowanych trybów/hostów, bez gwarancji sieci domowej lub produkcji. Nie deklarować kompatybilności niezależnych klientów na podstawie fixture Python. Nie wykonywać Stage II, produkcji, wydania GitHub, merge ani zamknięcia issue.

**Status: zaimplementowano wymagania Etapu I; wyniki hostowanego CI jeszcze niezweryfikowane.**
