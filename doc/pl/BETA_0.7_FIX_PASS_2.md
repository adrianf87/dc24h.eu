# Beta 0.7.x — Fix Pass 2: WebAuthn, MFA i sesje (0.7.5–0.7.8)

**Status: wykrytą wadę wyścigu uprawnień naprawiono; testy ukierunkowane lokalnie przeszły. Końcowe CI na nowym SHA pozostaje niezweryfikowane. NO-GO dla merge i wdrożenia.** Dotyczy tylko Fix Pass 2 z [#238](https://github.com/adrianf87/dc24h.eu-high-starter/issues/238) na istniejącej gałęzi `beta-0.7.x-stage-full` i w roboczym [PR #239](https://github.com/adrianf87/dc24h.eu-high-starter/pull/239).

## Naprawa

W operacjach `passkey/device/rename` i `passkey/device/revoke` prywatna brama najpierw sprawdzała uprawnienia C++, a następnie asynchronicznie odczytywała strumieniowaną treść JSON żądania. Jeżeli w tym czasie autorytet C++ cofnął granty i inne żądanie przeglądarki nie unieważniło mapy sesji gatewaya, operacja mogła zmienić stan passkey na podstawie już nieaktualnej decyzji. Naruszało to kontrakt współbieżnej zmiany grantów etapu II. W `webadmin/server/remote-gateway.ts` po poprawce brama **ponownie pyta C++ o aktualne uprawnienia po odczytaniu całej treści, bezpośrednio przed zapisem**. Po tej asynchronicznej autoryzacji zachowane kontrole mapy sesji, pending-logout, expiry i passkey-epoch sprawdzają, czy sesja nie została wylogowana, wymieniona, przeterminowana albo cofnięta przez zmianę epoch. Brak odpowiedzi C++ oznacza odmowę, nie zgodę.

Test w `webadmin/tests/remote-passkey-gateway.test.ts` wstrzymuje rzeczywisty asynchroniczny iterator body, odbiera grant C++ i dopiero kończy odczyt. Wymusza dwie sytuacje: cofnięcie uprawnień podczas przesyłania żądania zmiany nazwy oraz podczas cofania passkey. Obie operacje są odrzucone (`403`), klucz pozostaje niezmieniony, a stara sesja traci dostęp.

## Przegląd czterech patchy

| Patch | Zakres | Wynik |
| --- | --- | --- |
| **0.7.5** | Rzeczywisty WebAuthn, zgodny restore, Origin/RP ID, jednorazowe challenge | Testy kryptograficzne przeszły; odtworzenie w prawdziwym Chromium i MariaDB wymaga CI Ubuntu |
| **0.7.6** | Dwa passkeys, liczniki, backup, własność kont, unieważnienie i epoch | Testy lokalne przeszły, bez dodatkowej potwierdzonej usterki |
| **0.7.7** | TOTP, cofnięcie zegara, replay, rotacja offline, zachowanie plików | Testy lokalne przeszły, bez dodatkowej potwierdzonej usterki |
| **0.7.8** | Wiele sesji, CSRF, opóźnione odpowiedzi, wylogowanie i zmiana uprawnień | **Naprawiono wyścig cofnięcia grantów przy zmianie/odwołaniu passkey** |

### Szczegółowy rejestr źródeł i zachowanych regresji

| Patch | Sprawdzone źródła | Granica / wynik |
| --- | --- | --- |
| 0.7.5 | `remote-webauthn.ts`, `beta07-webauthn-restore.spec.ts`, `remote-webauthn.test.ts`, hosted integration `beta06_authenticated_api_process_tests.cpp` | Zachowane rzeczywiste ES256, Origin/RP/challenge i jednokrotne użycie; przeglądarkowe restore wymaga hosted Chromium i dopasowanego SQL v11 + pięciu plików |
| 0.7.6 | `remote-passkeys.ts`, `remote-passkeys.test.ts`, `remote-passkey-gateway.test.ts` | Zachowane liczniki trwałe, stała backup eligibility, izolacja kont, odwołanie urządzeń, epoch/sesje i testy pozostałego urządzenia; lokalnie PASS, bez innej potwierdzonej wady |
| 0.7.7 | `remote-mfa.ts`, `remote-mfa.test.ts`, `remote-passkey-recovery.test.ts`, kontrole replay/limiter | Zachowany ledger zużytych kroków, przerwany append, rollback, rotacja przy zatrzymanych writerach, odtworzona historia, ścisłe pliki prywatne i audyt; lokalnie PASS |
| 0.7.8 | `remote-gateway.ts`, `remote-gateway-auth.test.ts`, `remote-passkey-gateway.test.ts` | Naprawiono grant-revocation race dla streamed rename/revoke. Zachowano regresje wielu sesji, rotowanego CSRF, jednorazowych challenge, opóźnionych odpowiedzi i logout; lokalnie PASS |

## Kontrola i działania operatora

- Testy ukierunkowane: **54/54**; TypeScript i `git diff --check`: bez błędów.
- Cały zestaw Node: 147 zaliczonych; trzy niezaliczone z przyczyn środowiskowych (nie liczyć jako PASS): próby gniazd Unix zakończyły się `listen EPERM` z powodu ograniczeń lokalnego środowiska.
- Playwright: brak lokalnego Chromium; pobranie zakończyło się HTTP 403. Nie przypisujemy sukcesu testowi przeglądarkowemu.
- Wymagana pełna macierz **GitHub-hosted Ubuntu 22.04/24.04/26.04 na jednym końcowym SHA**, wraz z C++, WebAdmin/Chromium, CodeQL, sanitizerami, systemd, ADC/ADCS/TLS, sparowanym SQL v11 i pięcioma plikami, rollbackiem pakietów oraz benchmarkami. Wszystkie właściwe testy ukierunkowane i pełna bramka hosted pozostają wymagane. Skorelować statusy jobów, zanonimizowane artefakty oraz źródłowe SHA z nowym commitem. Ani kolejka, ani PASS wcześniejszego head nie dowodzą odbioru Fix Pass 2.

W przekazaniu draft PR zapisać faktyczny wypchnięty SHA i nowe URL przebiegów. Po wypchnięciu commita sprawdzenie ostatecznego CI i formalna akceptacja pozostają osobnym krokiem. Zgodnie z decyzją Ownera **nie czekamy na wyniki uruchomionego CI**. Nie wykonujemy merge, deploymentu, aktualizacji produkcji ani zmian grantów. Nie zmieniono schematu MariaDB, uprzywilejowanego modelu grantów C++, poświadczeń wystawionych przeglądarce, usług produkcyjnych ani publicznego nasłuchu. Zachować PR draft, chronione main i blokadę wydania/wdrożenia do odrębnej autoryzacji Ownera. Dalsze Fix Pass 3–5 wymagają osobnych poleceń.

[Oryginał EN/US](../us/BETA_0.7_FIX_PASS_2.md).
