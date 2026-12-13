# Beta-0.8.x — Fix Pass 1, poprawki Etapu I (`0.8.1–0.8.4`)

Zadanie [#240](https://github.com/adrianf87/dc24h.eu-high-starter/issues/240), wspólna gałąź `beta-0.8.x-stage-full`, draft [PR #241](https://github.com/adrianf87/dc24h.eu-high-starter/pull/241). Prace nie dotyczą Etapów II–V, nie są zgodą na wdrożenie i nie upoważniają do scalenia do `main`.

## Potwierdzony problem w testach

GitHub Actions [45465183203](https://github.com/adrianf87/dc24h.eu-high-starter/actions/runs/45465183203) zakończyły wszystkie sześć zadań C++ Debug/Release na trzech hostowanych Ubuntu niepowodzeniem na `accounts.adc_authentication.process`. Test odebrania dostępu wykonywał `UPDATE ... WHERE name='RegisteredADC'`, ale jest to **nick ADC** powiązany z kontem `AuthAccountOne` w odizolowanej bazie. Zmiana dotyczyła **zera** rekordów. Po restarcie konto słusznie nadal mogło się zalogować.

Poprawka:

1. Ustalenie konta przez tabelę tożsamości `dc24h_account_identities` i rzeczywistą unikalną relację `dc24h_account_identities.nickname → account_id`; aktualizować tylko powiązany rekord.
2. Wymaganie zmiany dokładnie jednego wiersza przy odebraniu i przywróceniu statusu. Zmiana zera wierszy jest jawnym błędem, dopuszczalnym wyłącznie w końcowym best-effort cleanup testu.
3. Odczyt rzeczywistego statusu po zmianie i przerwanie testu, jeśli nie jest zgodny.
4. Kontrola rozłączenia starej sesji oraz odmowy na ADC i ADCS po **kontrolowanym restarcie huba**.
5. Przywrócenie fikcyjnego konta do stanu aktywnego po teście; żadna baza produkcyjna nie jest modyfikowana.

Nie implementowano automatycznego odbierania uprawnień na żywo. Obecny serwer C++ odczytuje uprawnienia podczas uruchamiania i wymaga restartu po zmianie.

## Pozostałe kontrole

- **0.8.1:** niezależny `ncdc` musi mieć prawdziwą wersję i skróty SHA-256; fikcyjne raporty DC++/AirDC++, pominięcia, błędy i duplikaty są odrzucane. Dodano test odmowy także dla błędu ukrytego pod `status="run"`.
- **0.8.3:** przejrzano ochronę tokenów, TTH/SCH/RES, CTM/RCM, odmowę niewłaściwego odbiorcy i utrzymanie połączeń po błędach. Nie potwierdzono nowej usterki w kodzie serwera.
- **0.8.4:** po wymianie certyfikatu ADCS połączenie nieszyfrowane może zakończyć się tylko EOF/resetem albo poprawnym fatalnym alertem TLS. Dowolna odpowiedź aplikacyjna nie może przejść testu.

## Rejestr sprawdzonych kontraktów i regresji

| Patch | Dowód i rozstrzygnięcie |
| --- | --- |
| 0.8.1 | Ponownie sprawdzono obowiązkową wersję pakietu ncdc, SHA-256 indeksu APT/pakietu i wykonywalnego pliku, ścisłe dopasowanie przypadków JUnit, źródłowy SHA, przypięte trzy obrazy Ubuntu oraz jawne stany DC++/AirDC++ `untested`. Bramka odrzuca fikcyjnych klientów, wrong head, brakujące/podwójne/niezaliczone testy i niefinitywne czasy. Dodano regresje, w których węzeł `<failure>`, `<error>` lub `<skipped>` ma pierwszeństwo przed pozornym sukcesem `status="run"`. |
| 0.8.2 | Potwierdzony błąd mapowania nicku na konto w jednorazowej MariaDB; dokładnie jeden zmieniony wiersz, zweryfikowany status, zamknięcie starej sesji, odmowa disabled ADC/ADCS i jawne przywrócenie statusu. Wymaga kontrolowanego restartu C++, nie hot revocation. |
| 0.8.3 | Realne skierowane TTH ADC/ADCS, token DRES, odmowa pasywnego CTM, ponowne przejście w TCP i odmowa nieznanego SID. Dotychczasowe ncdc search, peer-token, port-scope, transfer-limit i error-recovery pozostają obowiązkowe. Bez nowego potwierdzonego błędu; fixture Python nie jest dodatkowym niezależnym dostarczonym klientem. |
| 0.8.4 | TLS 1.2/1.3, hostname, wymiana certyfikatu, stare zaufanie, niedopasowany klucz, stary szyfr i downgrade. Poprzednia asercja plaintext sprawdzała tylko brak dwóch konkretnych komend ADC, więc dowolne inne bajty mogły przejść. Teraz ograniczony fatal alert TLS lub EOF/reset, nigdy dane aplikacyjne. Zachowano kontrole starego/nowego CA i zakaz publicznego/plaintext fallbacku. |

### Źródła testów

- `tests/adc_authentication_process_tests.cpp` — rzeczywisty join MariaDB przez mapowanie nicku, liczba zmienionych wierszy, status, zamknięcie starej sesji, odmowa ADC/ADCS i zatwierdzone re-enable. Bez produkcyjnego SQL.
- `tests/tls_security_process_tests.py` — ścisłe `assert_fatal_tls_alert_or_eof` dla plaintext przy cutover ADCS, ograniczone odczyty i EOF/reset.
- `tests/beta08_stage1_gate_tests.cpp` — węzły failure/error/skipped wymaganych CTest blokują false PASS pomimo status="run".

Przed publikacją historycznie wymagano lokalnych kontroli Python static/gate, dokumentacji i frontendu. Rzeczywiste regresje MariaDB/C++/OpenSSL nie są odtwarzalne w ograniczonym workspace bez pełnego hosted build; muszą przejść na nowym dokładnym SHA. ncdc pozostaje jedynym wykonywanym niezależnym klientem, DC++/AirDC++ są nieprzetestowane, awarie TLS/certyfikatów syntetyczne.

**Testy:** wymagane są rzeczywiste zadania C++, WebAdmin, CodeQL, sanitizery i VM na tym samym SHA na GitHub-hosted Ubuntu 22.04/24.04/26.04. Bez Debian, prywatnych runnerów i serwera produkcyjnego. Po wypchnięciu zmian oraz uruchomieniu CI **zakończyć działanie bez czekania na wyniki**.

**Stan:** poprawki przygotowane; wyniki nowego CI niezweryfikowane, PR pozostaje Draft. Dalsze Fix Passy wymagają osobnych poleceń właściciela.

Przekazanie zachowuje Etapy II–V już obecne na istniejącej gałęzi i PR #241, bez ich akceptacji. Pending/failed nie jest zgodą Ownera. [Oryginał EN/US](../us/BETA_0.8_FIX_PASS_1.md).
