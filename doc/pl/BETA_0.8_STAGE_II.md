# Beta-0.8.5–0.8.8 — Etap II, WebAuthn, MFA i bezpieczeństwo sesji

Jednostka pracy 2 z 10, zadanie [#240](https://github.com/adrianf87/dc24h.eu-high-starter/issues/240), wspólna gałąź `beta-0.8.x-stage-full` i roboczy [PR #241](https://github.com/adrianf87/dc24h.eu-high-starter/pull/241). Etap I pozostaje zachowany, kolejne etapy III–V i pięć Fix Passów wymagają osobnej zgody Ownera. Implementacja nie jest odbiorem, merge approval ani wdrożeniem. Bez zmian na produkcji, w MariaDB v11, pięciu plikach prywatnych i uprawnieniach C++.

## Fix Pass 2 — niezależna weryfikacja (jednostka 7/10)

Potwierdzono i naprawiono dwa błędy:

1. **Podmiana sekretu TOTP przy zachowanym mtime:** Weryfikator miał przypięty inode/size/mtime i skopiowany sekret, ale nie uwierzytelniał treści. Poprawna podmiana seeda tej samej długości z przywróconym mtime mogła pozostawić stary sekret w pamięci po zamierzonej rotacji. Teraz przy uruchomieniu wiąże sumę SHA-256 z zawartością, a przed każdą próbą weryfikuje ograniczony digest SHA-256 i ctime przypiętego pliku, w tym ponowny odczyt podczas otwierania. Test podmienia poprawny sekret na inny o tej samej długości, przywraca `mtime`, wymaga odmowy oraz braku dopisania do historii zużytych kodów. To kontrola aktywnego procesu, nie podpis pliku po restarcie.
2. **Zapis passkey przed odmową końcowego audytu:** Jeśli klucz został już zapisany, ale końcowy audyt lub kontrola sesji odmawia zakończenia, wszystkie wcześniejsze sesje konta są teraz unieważniane nawet przy odpowiedzi HTTP 403. Test dwóch sesji wymusza awarię audytu `passkey_enrolled` i sprawdza odmowę obu ciasteczek; zapisany klucz nie jest pozornie cofany.

Ponownie sprawdzono: podpisane ES256 WebAuthn, Origin/RP/UP/UV i challenge; monotoniczność podpisanego licznika i niezmienność backup eligibility, cofnięcie klucza/epoch oraz uprawnienia C++; trwałość zużytych kroków TOTP, niezależne weryfikatory, rotację i cofnięcie zegara; podmianę licznika passkey i limitu prób przy tej samej długości/mtime; jednorazowe challenge, CSRF i stare sesje. **Wirtualny uwierzytelniacz Chromium nie certyfikuje fizycznego ani synchronizowanego urządzenia.**

**Nadal otwarte:** Pełny restart po poprawnie sfałszowanej offline zawartości katalogu passkey/limitów schema 1 nie jest uwierzytelniany przez hash trzymany tylko w pamięci. Wymaga osobnej zgody Ownera na trwały MAC/anchor, migrację i rollback; tego formatu nie zmieniano. Lokalnie przeszło 26 celowanych testów Node i TypeScript. Wyniki przeglądarki, pełnego CI Ubuntu 22.04/24.04/26.04, C++/Apache/MariaDB oraz odtwarzania pozostają do niezależnej kontroli dla dokładnego SHA po push. Bez merge, publikacji ani wdrożenia.

| Patch | Zmiana |
| --- | --- |
| **0.8.5** | Wirtualny Chromium podpisuje próbę logowania, a restart bramy i zgodne odtworzenie pięciu plików odrzuca stary challenge. Ucięty katalog jest odrzucany; nowe logowanie wymaga świeżej ceremonii i hasła. Pełny C++/Apache/Node/MariaDB dowodzi tego wyłącznie w hostowanym CI. |
| **0.8.6** | Otwarte katalogi passkey sprawdzają również SHA-256 zawartości, aby wykryć fałszywe cofnięcie licznika przy tej samej długości i mtime. Równoległe cofnięcie klucza wygrywa ze starszą zmianą nazwy. |
| **0.8.7** | Analogiczna ochrona wykrywa podmianę liczby prób w otwartym pliku limitera. Zachowano testy replay TOTP, rotacji offline, cofnięcia zegara i trwałych limitów po zwykłym restarcie. |
| **0.8.8** | Nowe logowanie hasłem+TOTP lub hasłem+passkey przekazuje do innych kart wyłącznie stały sygnał utraty poprzedniej sesji. Stare metryki znikają, formularz ma fokus, komunikaty EN/PL nie ujawniają sekretów. |

## Szczegółowy rejestr patchy i regresji

| Patch | Źródło, zachowanie i ograniczenie |
| --- | --- |
| 0.8.5 | `beta07-webauthn-restore.spec.ts`: rzeczywista asercja Chromium przed zatrzymaniem writera HTTPS, wyczyszczenie challenge w pamięci jako cold gateway, odtworzenie pięciu plików, odmowa starej asercji i uciętego katalogu, nowa podpisana ceremonia. `beta06_authenticated_api_process_tests.cpp` osobno reautoryzuje realne C++/Node/Apache z dopasowaną MariaDB v11 i plikami. Nie eksportuje prywatnego klucza authenticatora; nie certyfikuje fizycznego/synced urządzenia ani produkcyjnego restore. |
| 0.8.6 | `private-catalog-integrity.ts` haszuje SHA-256 za sprawdzonym deskryptorem `O_NOFOLLOW` i wykrywa poprawnie ukształtowane cofnięcie licznika przy identycznej długości i przywróconym mtime. Gateway test dowodzi, że równoległy revoke wygrywa z opóźnionym rename. Zachowane konto, epoch, grant, backup i licznik. Zaufany digest procesu nie jest kryptograficznym offline source-of-truth ani ochroną przed przejętym runtime. |
| 0.8.7 | Ten sam guard dla otwartego limitera; test zmienia budżet z 4 na 1 przy zachowaniu inode/size/mtime, live store fail closed. Obowiązują TOTP rotation, replay, clock reversal, utrata audytu i trwałe budżety. Bez trwałego MAC/anchor nie można uwierzytelnić prawidłowo wyglądającej offline podmiany po restarcie; zmiana formatu wymaga zgody, migracji i rollbacku. |
| 0.8.8 | `RemoteApp.tsx` wysyła wyłącznie stały sygnał BroadcastChannel `session-revoked` po udanym TOTP/passkey login oraz dotychczasowym logout. Playwright sprawdza zniknięcie prywatnych metryk drugiej karty, fokus pola logowania i bezsekretowe EN/PL; zachowane CSRF/expiry/late-response. Broadcast to unieważnienie cache UI, nie autorytet serwera ani logout między urządzeniami; C++ nadal kontroluje chronione żądania. |

## Procedura bezpieczeństwa przy uszkodzeniu pliku

1. Zatrzymaj i odizoluj bramę, nie nadpisuj uszkodzonego pliku ani nie twórz pustej historii TOTP, passkey, audytu lub limitów.
2. Zabezpiecz zgodną, zweryfikowaną kopię MariaDB v11 i wszystkich pięciu prywatnych plików, ze ścisłymi prawami właściciela i bez symlinków.
3. Przeprowadź kontrolę kopii i ewentualną próbę odtworzenia w **świeżym, odizolowanym** środowisku. Nie podmieniaj aktywnej bazy produkcyjnej.
4. Restart produkcyjny i decyzja o przywróceniu dostępu należą wyłącznie do Ownera.

**Ograniczenie 0.8.7:** SHA-256 porównywany ze stanem w pamięci wykrywa podmianę w działającym procesie, nawet przy niezmienionym mtime. Po całkowitym wyłączeniu wszystkich procesów nie można wiarygodnie uwierzytelnić poprawnie wyglądającego pliku zmienionego offline bez osobnego trwałego podpisu/MAC. Wymaga to jawnie zatwierdzonego projektu migracji i rollbacku — **nie deklarujemy odporności na restartową podmianę**.

Lokalnie: **59** testów bezpieczeństwa Node, **4** testy bramki Etapu II i **4** Etapu I oraz build TypeScript/Vite przeszły. Chromium tutaj nie uruchomiło się (`socket() EPERM`); nie zaliczamy przeglądarki na podstawie tego przebiegu. Nowa bramka wymaga realnego wyniku Playwright i zgodnego C++/Node/Apache/MariaDB na GitHub-hosted **Ubuntu 22.04, 24.04 i 26.04**.

Po push kończymy **bez oczekiwania na CI**. Pending to nie akceptacja. Bez merge, tagu, publikacji pakietu i deploymentu; Etap III wymaga osobnego polecenia Ownera.

## Bramka exact-head Ubuntu i przekazanie Ownera

Stage4 disposable VM uruchamia `beta_evidence beta08-stage2` dopiero po rzeczywistym Playwright i odtworzeniu C++/Node/Apache/MariaDB. Fail closed przy brakujących, podwójnych, skipped lub failed przypadkach browser, złym SHA/obrazie Ubuntu, braku dowodu restored browser login/replay/revoke lub fikcyjnym sukcesie grantu C++; zapisuje jedynie redagowany `beta08-stage2-authentication.json`. Syntetyczne pozytywne/negatywne przypadki `beta08_stage2_gate_tests.cpp` nie są dowodem hosted.

Pełna matryca final-head GitHub-hosted Ubuntu 22.04/24.04/26.04 obejmuje C++ Debug/Release, WebAdmin/Chromium, CodeQL, sanitizery, ADC/ADCS/TLS, systemd, recovery/rollback i benchmark. Każdy skipped-required, pending, failed lub wrong-head blokuje odbiór. Bez twierdzeń o fizycznym passkey, RPO/RTO, SLA, publicznym WebAdmin i logowaniu bez hasła.

Historyczne lokalne 59 regresji Node, cztery testy każdej z bramek I/II, TypeScript/Vite i diff checks zaliczone; oddzielne Fix Pass 2 miało 26 testów. Chromium socket() EPERM nie jest PASS. MariaDB v11, pięć owner-only plików i ich formaty, C++20 password/grant, prywatne HTTPS oraz historyczne metadane `beta-0.7.20` pozostają bez zmian w tej jednostce. Aktualizacja kandydata należy do Etapu V. Zapisać rzeczywisty SHA i URL nowego CI w PR #241, nie odpytywać do zakończenia. [Oryginał EN/US](../us/BETA_0.8_STAGE_II.md).
