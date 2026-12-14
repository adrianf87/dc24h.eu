# beta-0.6.1–beta-0.6.16 — instrukcja operatora i bezpieczne odtwarzanie

Gałąź: `beta-0.6.x-stage-full` · [Issue #236](https://github.com/adrianf87/dc24h.eu-high-starter/issues/236) · [roboczy PR #237](https://github.com/adrianf87/dc24h.eu-high-starter/pull/237). **Bez wdrożenia produkcyjnego, bez automatycznego scalenia.** Etap I zakończył się zielonym CI dla `ea3cd114`. [Etap II](BETA_0.6_STAGE_II.md) osobno sprawdza i naprawia wszystkie 16 patchy oraz wymaga nowego CI dla końcowego SHA.

## Stałe granice zaufania

C++20 jest jedynym autorytetem kont, haseł i grantów. Zdalny WebAdmin to uwierzytelniona projekcja tylko do odczytu przez lokalny Node i Apache HTTPS. Hasło+TOTP albo hasło+zarejestrowany passkey, nigdy logowanie bez hasła ani surowy token API w przeglądarce. Node i prywatny brzeg Apache są wyłącznie loopback/TLS; brak publicznego nasłuchu, dowolnego proxy, start/stop huba przez panel, migracji SQL lub zmiany schematu. MariaDB v11 i dokładnie pięć magazynów pozostają powiązane dla odtwarzania przy zatrzymanych writerach. Wiek odczytu to monotoniczny czas od odebrania w przeglądarce, a nie świeżość audytu serwera. Utrata klucza lub magazynu oznacza odmowę offline, nie bootstrap ani reset limitów na żywo.

## Rejestr patchy i źródła dowodów

| Zakres | Zmiana | Źródło akceptacji | Granica dowodu |
| --- | --- | --- | --- |
| 0.6.1–0.6.4 | Pochodzenie, rzeczywiste uwierzytelnione HTTPS, identyfikatory diagnostyczne i liczbowe obciążenie | `beta_evidence ci-provenance`, `tests/beta06_authenticated_api_process_tests.cpp`, `beta06_auth_gate`, artefakty Ubuntu CI | 24 syntetyczne żądania hasło+TOTP, nie SLA ani pomiar passkey w przeglądarce |
| 0.6.5–0.6.8 | Sprzątanie kopii, świeże logowanie po restore, rollback starego binarium i offline token cutover | `tests/stage4_private_recovery_tests.cpp`, `tests/beta06_previous_version_rollback.cpp`, `tests/beta06_gateway_token_rotation_tests.cpp` | Brak atomowości online SQL/plików, pełnego WebAuthn restore i downgrade pakietu dystrybucji |
| 0.6.9–0.6.12 | Korpus protokołu, sprawiedliwość dla wolnych peerów, wymiana certyfikatu, ograniczone zamykanie | `tests/beta06_adc_compatibility_corpus.json`, `tests/adc_login_process_tests.py`, `tests/tls_security_process_tests.py`, `tests/adc_close_process_tests.cpp` | Deterministyczne klienty loopback; bez certyfikacji DC++/AirDC++ |
| 0.6.13–0.6.16 | UI incydentów read-only, lokalne potwierdzenie klawiaturą, bramka awarii/endurance, wersje i dokumentacja | `webadmin/tests/remote-gateway.spec.ts`, `beta_evidence integrated-chaos`, GitHub-hosted workflow | Niezależne syntetyczne okna awarii, nie RPO/RTO produkcji ani jednoczesny chaos całej floty |

## Przed jakąkolwiek operacją

1. Potwierdź, że to **izolowane, testowe środowisko** z fikcyjnymi kontami. Nie wykonuj testów awarii, limitów ani odtwarzania na prawdziwym hubie lub danych użytkowników. Do pomiarów służą tylko GitHub-hosted Ubuntu 22.04, 24.04 i 26.04. Brak testów na Debian/Xeon i brak twierdzeń o pojemności produkcyjnej.
2. Zatrzymaj wszystkich zapisujących: serwer C++, lokalną bramę Node i usługi mogące zmieniać MariaDB lub pięć plików bramy. Sprawdź brak aktywnych połączeń i procesów zapisujących. Nie próbuj internetowego przełączenia usług.
3. Stwórz kopię testowej MariaDB v11 i **komplet** plików `mfa.json`, `replay.jsonl`, `audit.jsonl`, `passkeys.json`, `rate-limits.json`. Zachowaj spójny manifest i integralność, właściciela oraz prawa `0700` katalogów / `0600` plików. Odmów odtwarzania, jeśli brakuje choć jednego elementu, istnieje dowiązanie symboliczne lub zgadza się tylko część sum.

## Odtwarzanie i weryfikacja logowania

1. W osobnym, pustym katalogu odtwórz SQL i pięć plików z **tej samej zatrzymanej migawki**. Nie nadpisuj istniejących katalogów ani działających kont. Uruchom testową MariaDB i usługi C++/Node/Apache wyłącznie na loopback.
2. Potwierdź odczyt `/api/v1/status` z uruchomionego huba, **zatrzymaj hub**, a dopiero potem uruchom oddzielny `dc24h-account-admin` na prywatnym gnieździe API. Hub nie realizuje logowania administratora; test hasła + TOTP oraz 24 odczyty HTTPS wykonuj z uprawnioną usługą administracyjną i oczekuj `server.running=false` podczas konserwacji. Uruchamiaj **dwa równoczesne odczyty co 2200 ms** (średnio jeden co 1100 ms), aby podwójna weryfikacja grantu nie przekroczyła limitu 24 autoryzacji na 10 sekund; zmierzony RPS zawiera te odstępy i nie jest przepustowością maksymalną. Nie uruchamiaj obu usług równolegle na tej samej bazie. Sprawdź odmowę starej sesji/cookie, zużytego kodu TOTP, cofniętych uprawnień oraz unieważnionych kluczy passkey. Obecna próba automatyczna potwierdza odmowę opcji unieważnionego klucza, ale **nie jest pełnym testem przeglądarkowej ceremonii WebAuthn**; nie traktuj jej jak zakończonego testu logowania passkey po odtworzeniu.
3. Ćwiczenie historycznego rollbacku kompiluje oddzielnie przypięte źródła beta-0.5.16 (`5cd7b571fd974cbb7d59d8e4478185ff819e248a`) i uruchamia poprzednią binarkę na **nowej** testowej instancji MariaDB + pięciu plikach. To nie jest wycofanie paczki przez menedżer systemowy ani instrukcja downgrade produkcyjnej bazy.

## Rotacja tokenu i certyfikatu

- Rotacja tokenu API: najpierw zatrzymaj zapisy, odczekaj ponad 60 s od końca ostatniego wiadra limitera i sprawdź integralność `rate-limits.json`. Program C++ `beta06_gateway_token_rotation` (cel CMake przy `BUILD_TESTING=ON`) wymaga `--ack-stopped --ack-isolated`, jawnych bezwzględnych ścieżek `--token`, `--candidate`, `--backup`, `--rate-limits` i akcji `prepare`, następnie `commit`; po restarcie testuj uwierzytelniony, prywatny odczyt. W razie błędu ponownie zatrzymaj usługi i użyj `rollback`, o ile kopia poprzedniego tokenu jest prawidłowa. **Nie** zapisuj sekretu, cookie, TOTP ani hasła do logów/PR/Issue.
- Certyfikat ADCS i prywatnego Apache: wygeneruj poprawny certyfikat i klucz do testowej nazwy hosta; sprawdź okres ważności, łańcuch, nazwę i zgodność klucza. Zachowaj poprzedni komplet poza katalogiem wdrożenia; wymień go wyłącznie w izolacji i wykonaj kontrolowany restart. Żądaj weryfikacji nowego certyfikatu i odmowy starego zaufania, nie pozwalaj na downgrade do HTTP ani publiczne nasłuchiwanie.
- **Utrata tajnego tokenu lub katalogu MFA/replay/audit/passkeys/limitera:** nie generuj automatycznie pustych plików i nie omijaj limitów. Utrzymaj usługę wyłączoną, odtwórz kompletną, poprawną kopię i ponownie uwierzytelnij administratora.

## Ekran incydentów i uprawnienia

WebAdmin udostępnia jedynie zweryfikowane liczniki zbiorcze, informację czy hub deklaruje pracę oraz wiek ostatniego **odebranego przez przeglądarkę** odczytu. Brak danych o czynnościach odtwarzania jest pokazany jako „niedostępne”, nie jako „OK”. Przy błędzie 401/403, przerwanej dostępności lub przeterminowanych danych nie wolno korzystać z wcześniejszych liczników. Przycisk „Potwierdź lokalnie” zmienia tylko stan ekranu; nie wysyła żadnej akcji do huba, nie przywraca usług i nie nadaje uprawnień. Logowanie nadal wymaga **hasło + TOTP** lub **hasło + passkey**; decyzje o grantach pozostają w C++.

## Warunki liczbowe i raportowanie

- Prywatny fixture HTTPS: dokładnie 24 udane odczyty hasło+TOTP, zero błędów, niezerowy zmierzony RPS, p50/p95/p99 i ograniczenie p99 z wykonywalnej bramki `beta06_auth_gate`. CPU/RSS procesów administracyjnego C++ (account-maintenance), Node i Apache. Każde summary sprawdza grant dwa razy. Hub nie udostępnia `/api/v1/admin/access`; użycie gniazda działającego huba do POST administratora błędnie dawałoby HTTP 403 dla każdego realnego TOTP. Odmowy i błędy Node nie są udanym throughput. To obciążenie trybu konserwacji, nie równoległa pojemność działającego huba. Obraz Ubuntu, SHA i tożsamość fixture zgodne z końcowym head.
- Rzeczywiste smoke ADC i zweryfikowany ADCS: po 12 żądań. Następnie osobne trzy okna endurance po 32 żądania na profil względem przypiętego historycznego Ubuntu hosted baseline. Oddzielna matryca sześciu przypadków awarii sprawdza negocjację ADC, sprawiedliwość wolnych klientów, rzeczywistą wymianę TLS, trzy restarty, korupcję prywatnego restore i faktyczne systemd. Bramka zintegrowana wymaga wszystkich raportów upstream, dokładnego SHA i kompletnych niepominiętych wyników.
- Do PR/issue zapisać dokładny GitHub PR head SHA, OS release, URL przebiegów, tożsamość build/dependencies, liczby wyników, p50/p95/p99, RPS, błędy, CPU/RSS i ograniczenia. Raporty syntetyczne i zanonimizowane, bez prywatnego stanu i wartości poświadczeń.

## Rejestr ryzyk i ograniczeń

| Ryzyko | Obowiązek operatora | Niepotwierdzony zakres |
| --- | --- | --- |
| Passkey po restore | Zarejestrować i zweryfikować hasło+passkey na zatwierdzonym origin; nie zerować odwołanych katalogów | Brak pełnej rzeczywistej ceremonii WebAuthn w automatycznym restore |
| Historyczny rollback | Zatrzymać writerów, odtworzyć dopasowany SQL i pięć plików w nowym katalogu, sprawdzić SHA i stare źródło przed logowaniem | Rzeczywiście oddzielnie skompilowana 0.5.16, nie downgrade menedżera pakietów lub recovery hosta |
| Rotacja tokenu/certyfikatu | Offline po wygaśnięciu limitera, prywatna kopia tokenu, restart loopback, reautoryzacja i offline rollback | Brak atomowego online rollover między usługami; TLS wymaga restartu i walidacji |
| Nieaktualna informacja operatora | Ukrywać cache po 401/403/awarii lub wygaśnięciu wieku; potwierdzenie lokalne nie rozwiązuje incydentu | Brak wiarygodnej osi czasu utrzymania/odzyskiwania |
| Wolne klienty i zasoby | Zachować per-peer/global kolejki i timeouty, istniejącą kontrolę dopuszczenia loopback; zbadać regresję CPU/RSS | Budżety VM nie są pojemnością produkcji ani benchmarkiem Xeon/Debian |
| Utrata danych | Snapshot tylko przy zatrzymanych writerach; odrzucić symlinki, rozbieżny manifest, częściowy restore i zły audit/replay | Brak wspólnej transakcji online MariaDB i pięciu plików; RPO/RTO syntetyczne |
| Interoperacyjność ADC | Przypięty korpus wire, ścisły TLS i reconnect, zachować gramatykę oraz CID/PID | Brak zewnętrznej matrycy DC++/AirDC++ |

Fixture `beta06_previous_version_rollback.cpp` pozostaje przypięty do niezmiennego źródła beta-0.5.16. Nie aktualizować jego starego SHA ani oczekiwanej starej wersji runtime przy aktualizacji metadanych bieżącego wydania.

## Kryterium NO-GO / GO dla prac programistycznych

- **NO-GO:** choćby jeden wymagany job GitHub CI niepowodzenie/pominięty/w toku/anulowany/timeout, niezgodny SHA, niepełna dokumentacja, brak dowodu pełnej reautoryzacji albo uszkodzona migawka. Nie oznaczaj Etapu I jako ukończonego, nie zmieniaj statusu PR na gotowy, nie scalaj i nie wdrażaj.
- **Etap I ukończono dla `ea3cd114`; Etap II wymaga własnego GO:** całe CI na **tym samym nowym końcowym SHA** musi przejść na Ubuntu 22.04/24.04/26.04: C++ Debug/Release, React/Playwright, ASan/UBSan, CodeQL/audyt npm, faktyczny systemd, ADC/ADCS/TLS, uwierzytelniony HTTPS, MariaDB v11 + pięć plików, poprzednia binarka i testy awarii. Zapisz SHA, linki do workflow, numery próbek, p50/p95/p99, RPS, błędy, CPU/RSS i ograniczenia bez danych osobowych. PR pozostaje draft do zaliczenia skonsolidowanego Etapu II i końcowej bramki na nowym head. Zwykłe scalenie chronionego main i zamknięcie issue dopiero po obu jednostkach pracy i końcowych kontrolach. **Żaden z tych etapów nie uruchamia produkcji.**

Źródło techniczne i lista ryzyk: [EN/US Stage I](../us/BETA_0.6_STAGE_I.md).
