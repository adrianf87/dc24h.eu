# Beta-0.9.5–0.9.8 — Etap II: autentyczność prywatnego stanu i odzyskiwanie dostępu

Zadanie [#242](https://github.com/adrianf87/dc24h.eu-high-starter/issues/242), gałąź `beta-0.9.x-stage-full`, jeden roboczy [PR #243](https://github.com/adrianf87/dc24h.eu-high-starter/pull/243). Jednostka 2/10. **Nie wdrożono nowego schematu plików, MAC uruchamianego przy starcie, kluczy produkcyjnych ani migracji.** Wymagają odrębnej zgody Ownera.

## Wykonany zakres

| Patch | Wynik | Granica |
| --- | --- | --- |
| **0.9.5** | Powstał czysto pamięciowy model projektowy HMAC-SHA256 dla pięciu plików, osobnego hash pary SQL/backup, generacji i zewnętrznego punktu zaufania. Testy odmowy: plik tej samej długości/mtime, błędny klucz, brak klucza, niepełny zestaw, cofnięcie generacji, odtworzony manifest. | Model nie zapisuje plików i nie jest uruchamiany przez bramę; nie ma zgody na aktywację v2. |
| **0.9.6** | Ponownie testujemy istniejące podpisywanie *offline* pełnej kopii pięciu plików i SQL przy zmienionej zawartości z przywróconym mtime; zachowano testy historii TOTP, licznika prób i rollbacku zegara. | **Brak akceptacji aktywnej ochrony po zimnym restarcie** bez trwałego checkpointu i migracji. |
| **0.9.7** | Naprawiono wyścig: po zapisie nowego passkey, lecz przed zwróceniem wyniku, wyjątek weryfikatora nie pozostawia już aktywnych wcześniejszych sesji konta. Dodatkowo dwie równoległe prawdziwe sygnatury ES256 mogą podnieść licznik tylko raz. | Wirtualny Chromium nie certyfikuje fizycznych/synchronizowanych urządzeń. |
| **0.9.8** | Test utraty urządzenia, zachowania TOTP replay, izolacji drugiego konta i odmowy starego klucza po otwarciu katalogu. Test Playwright sprawdza EN/PL, fokus/klawiaturę i formularz hasło+TOTP po odmowie passkey. | Test UI nie zastępuje prawdziwej reautoryzacji C++; narzędzie offline wymaga niezależnej weryfikacji Ownera. |

## Szczegółowy kontrakt 0.9.5 — wyłącznie propozycja

`scripts/beta09_stage2_auth_proposal.py` działa wyłącznie w pamięci: nie otwiera/zapisuje prywatnych plików, nie przechowuje klucza, nie podpisuje zainstalowanego gatewaya, nie rotuje prawdziwego klucza ani nie zatwierdza backupu. Syntetyczne testy dowodzą jedynie arytmetyki modelu i warunków odmowy.

- Wiąże dokładnie pięć magazynów: `audit.jsonl`, `mfa.json`, `passkeys.json`, `rate-limits.json`, `replay.jsonl` wraz z dokładną liczbą bajtów i SHA-256 każdego, plus odrębny digest dopasowanej pary MariaDB-v11/private recovery. mtime, inode i hash w pamięci procesu nie zastępują trwałego korzenia zaufania.
- Proponowane kanoniczne, rozdzielone domenowo metadane HMAC-SHA256: schema `2`, ograniczona monotoniczna `generation`, detached `key_id`, `previous_mac`, pair digest, pięć per-file digestów i `mac`. Niezależny checkpoint Ownera przypina `(generation, mac)`; wszystkie pięć treści musi odpowiadać pinowi po cold start. Następny kandydat wymaga dokładnie `generation + 1` i przypiętego predecessor MAC. Stary poprawny manifest nie przechodzi względem nowszego checkpointu.
- Klucz to 256 losowych bitów, custody owner-only, polityka szyfrowania/backup i zweryfikowana kopia disaster-recovery poza hostem. HMAC nie zapewnia niezaprzeczalności ani niezależnej akceptacji człowieka.
- Zatwierdzona rotacja dwukluczowa musi wiązać starą uwierzytelnioną generację, nowy key ID i nową generację pod osobno sprawdzonym checkpointem. Zakaz cichej rotacji, trust-on-first-use, fallback przy brakującym kluczu i resetu do generacji 1. Utrata klucza/checkpointu wymaga niezależnie zweryfikowanego odzyskania, nie tworzenia zamiennika.
- Migracja wymaga zatrzymania wszystkich gateway writers, dopasowanej sześciokomponentowej kopii, przypięcia zweryfikowanego przedmigracyjnego korzenia, shadow dry-run uwierzytelnionej generacji na świeżym celu, testów failed fsync/partial capture/rollback i niezależnej zgody na cutover. Pięć magazynów i out-of-band checkpoint wymagają crash-consistent commit/recovery rules. Nie uruchamiać runtime przed przeglądem, implementacją i testami konkretnego protokołu journal/commit oraz v1 fallback/rollback.

## 0.9.6 — granica istniejącego cold-start

`tests/beta09_stage2_cold_start_tests.py` wykonuje istniejący opcjonalny stopped-writer `scripts/beta08_recovery_auth.py` z oddzielnym jednorazowym kluczem HMAC/checkpointem. Przepisuje każdy z pięciu syntetycznych plików snapshot na inną wartość tej samej długości i przywraca mtime; świeży verify odrzuca każdą zmianę dopasowanej kopii. Nie dowodzi to egzekwowania offline MAC przy runtime startup. Zachowane Node tests: one-use TOTP przez normalne restarty, odmowa brakującego replay ledger, brak resetu quota po czystym restarcie limitera, clock rollback refusal i in-process fingerprint invalidation.

Aktywne schema-1 mfa/replay/rate-limits/passkey nie mają niezależnego trwałego checkpointu runtime. Prawidłowo ukształtowana całkowicie offline podmiana przed cold restart pozostaje nieodróżnialna od autoryzowanego stanu. Brak bezwarunkowej deklaracji cold-start-tamper, anti-rollback, hardware passkey lub 429 po wrogiej podmianie. Model jawnie emituje `runtime_authenticity_activated: false`.

## 0.9.7 — wyścig sesji, revoke i wyjątek po zapisie

`remote-gateway.ts` zapisuje identyfikatory poświadczeń aktora przed weryfikacją enrollment. Jeśli ceremonia zapisze nowy klucz i rzuci wyjątek przed zwróceniem sukcesu, catch ponownie czyta katalog, unieważnia wszystkie wcześniejsze sesje aktora, a przy błędzie odczytu katalogu czyści wszystkie sesje. Wcześniej dopiero jawne true dowodziło persistence, zostawiając nieaktualne sibling sessions. Zachowana ochrona failed-completion-audit. Odrzucony duplikat finish bez ważnego pending challenge nie unieważnia niezwiązanej zdrowej sesji.

Regresje Node wymuszają durable-write-then-throw i utratę strict completion audit z dwiema sesjami. Rzeczywista ES256 wykonuje dwie nakładające się weryfikacje jednej podpisanej asercji: tylko jedna zwiększa trwały licznik. Istniejące HTTPS Chromium używa dwóch oddzielnych wirtualnych urządzeń przez dopasowany restore pięciu plików, odrzuca cofnięty klucz i starą asercję; nie certyfikuje fizycznych/synchronizowanych kluczy ani pełnego C++ auth.

## 0.9.8 — utrata czynnika i EN/PL

Fixture offline two-operator request odwołuje utracone urządzenie jednego aktora, zachowuje poświadczenie innego, utrwala epokę po ponownym otwarciu i dowodzi, że niezależny TOTP replay ledger nie jest zerowany. Następny niewykorzystany krok TOTP pozostaje dostępny dla nowego logowania gatewaya autoryzowanego hasłem, ale fixture nie wydaje grantu C++. Playwright EN/PL klawiaturą odrzuca passkey, czyści wpisane hasło, ustawia fokus pola konta i umożliwia istniejący formularz hasło+TOTP bez sekretów w tekście. Konieczne osobno zweryfikowana tożsamość i jawna stopped-gateway authority; ack nie jest kryptograficznym wieloosobowym zatwierdzeniem.

## Decyzje niezbędne przed 0.9.6

1. **Zarządzanie 256-bitowym kluczem:** niezależne od MariaDB i pięciu plików miejsce przechowywania, kopia awaryjna, uprawnienia i rotacja z dwoma zweryfikowanymi punktami zaufania. Nie wolno automatycznie tworzyć klucza po jego utracie.
2. **Trwały punkt antyrollbackowy:** `(generation, mac)` poza kopiowanym zestawem. Sam podpis HMAC w tym samym katalogu nie ochroni przed odtworzeniem starego, nadal poprawnie podpisanego stanu.
3. **Protokół spójności:** każdy zapis TOTP/replay, audytu, limitu i passkey wykonuje oddzielne fsync/rename. Manifest dopisywany po fakcie nie gwarantuje atomowości pięciu plików. Wymagany projekt dziennika/commitu i odmowy przy częściowym zapisie.
4. **Przejście v1 → v2 i rollback:** tylko po zatrzymaniu wszystkich writerów, zgodnej kopii MariaDB v11 + pięciu plików, próbie w izolacji oraz zatwierdzonej procedurze powrotu. Utrata checkpointu/klucza lub stan mieszany to **NO-GO**, nie reset zabezpieczeń.

## Bezpieczna procedura Ownera do czasu decyzji

- Zachowuj działający schemat v1; po incydencie zatrzymaj bramę i zabezpiecz kompletne, zweryfikowane kopie. Nie inicjuj pustego replay TOTP ani limitera, nie odtwarzaj samego pojedynczego pliku.
- Utracony passkey unieważniaj wyłącznie przez istniejący operator-only tryb offline, po niezależnym potwierdzeniu tożsamości i praw, z trwałym wpisem audytu i restartem. Dwie nazwy operatorów są oświadczeniami, nie podpisami dwóch osób.
- Po odzyskiwaniu sprawdź brak starego urządzenia, epoch, jednorazowość TOTP i nowy login z hasłem oraz aktywnym drugim czynnikiem. Nie ujawniaj sekretów, pełnych katalogów ani kopii SQL w GitHub Actions.
- **Nie uznawaj wszystkich czterech patchy za gotowe produkcyjnie.** Aktywacja 0.9.6 jest jawnie wstrzymana przez wymaganie osobnej akceptacji Ownera. Green CI z testów projektowych tej blokady nie usuwa.

CI jest uruchamiane wyłącznie na GitHub-hosted Ubuntu 22.04/24.04/26.04; wyniki wymagają kontroli dla dokładnego SHA po zakończeniu. Zgodnie z poleceniem po push/uruchomieniu CI kończymy bez czekania. Bez merge do `main`, wydania, migracji lub deploymentu.

## Wykonywalne bramki i przekazanie

`.github/workflows/build.yml` i `stage4-ubuntu-vm-validation.yml` wykonują nowe design-only oraz authenticated-backup negative tests na GitHub-hosted Ubuntu 22.04/24.04/26.04. Hosted Chromium wykonuje nowy test fallback wraz z dotychczasowym zestawem, Node jobs — race/recovery/signature regresje. Tylko ukończone exact-head raporty browser, C++/MariaDB/Apache/Node, systemd, sanitizer i security kwalifikują swoje kontrole. Design-only PASS nie dowodzi ukończenia Owner-gated runtime migracji 0.9.6. Odnotować wypchnięty SHA w PR #243 i pozostawić draft; main, MariaDB v11, formaty pięciu magazynów oraz historyczna wersja produktu beta-0.8.20 bez zmian w tej jednostce. Bez publikacji/wdrożenia.

[Oryginał EN/US](../us/BETA_0.9_STAGE_II.md).
