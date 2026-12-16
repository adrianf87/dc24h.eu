# Beta 0.8.9–0.8.12 — Etap III: spójna kopia, autentyczność i próbny rollback

Dotyczy wyłącznie jednostki pracy 3 (Etap III) z [Issue #240](https://github.com/adrianf87/dc24h.eu-high-starter/issues/240), tej samej gałęzi `beta-0.8.x-stage-full` i szkicu PR #241. **Nie jest to procedura wdrożenia produkcyjnego ani gwarancja RPO/RTO.** MariaDB pozostaje w schemacie v11, a C++ zachowuje wyłączną władzę nad hasłami, kontami i uprawnieniami.

Późniejszy przegląd: [Fix Pass 3 — ustalenia i ograniczenia](BETA_0.8_FIX_PASS_III.md). Poniższy opis Etapu III pozostaje do śledzenia historii zmian.

## 0.8.9 — kopia sześciu elementów bez symlinków

1. Zatrzymaj wszystkie procesy zapisujące do C++/MariaDB i Node gateway. Blokada SQL nie zatrzymuje zapisów do pięciu prywatnych plików.
2. Utrzymaj blokadę odczytu MariaDB przez eksport SQL, kopię kompletu `mfa.json`, `replay.jsonl`, `audit.jsonl`, `passkeys.json`, `rate-limits.json` i powiązanie manifestów z dokładnym SHA. Żadnych kopii z aktywnego systemu ani do istniejącego celu.
3. `remote-private-path.ts` sprawdza teraz **wszystkie składniki ścieżki** prywatnego magazynu, przez lstat, wykonuje drugi stabilny przebieg inode i wymaga końcowego owner-only directory. Dowiązanie symboliczne w katalogu pośrednim, jego zamiana po uruchomieniu lub element niebędący katalogiem lub niedozwolone uprawnienia powodują odmowę. Ta sama kontrola dotyczy MFA/replay, audytu, passkey, limitera i bootstrapu, z ponowną walidacją przed aktualizacją. Końcowe pliki zachowują O_NOFOLLOW, owner/mode i kontrolę inode. Nadal wymagane jest fizyczne odizolowanie zapisu; kontrole użytkowe nie zastępują atomowego `openat2(RESOLVE_NO_SYMLINKS)` przy wrogich jednoczesnych rename. Syntetyczne przypadki Node odrzucają dawny alias pośredniego przodka we wszystkich pięciu magazynach i bootstrapie. Zachowane regresje Python backup/paired source/SQL preflight odrzucają częściowe, rozdarte, cross-generation i nadpisujące kopie.

## 0.8.10 — dodatkowy podpis HMAC i ochrona przed ponownym użyciem

Historyczny `recovery-pair.json` i jego sumy SHA-256 dowodzą spójności, **nie tożsamości autora**. Nowy opcjonalny `beta08_recovery_auth` przyjmuje oddzielny losowy 32-bajtowy klucz HMAC-SHA256 i niezależnie przypięty identyfikator oparty na SHA-256. Opcjonalny detached HMAC i oddzielny owner-only anti-reuse ledger są dystrybuowane niezależnym offline trust channel i zachowywane również przez rollback. Tworzy plik `recovery-auth.json`, sprawdza manifest i prowadzi osobny rejestr już zatwierdzonych kopii. Klucz i rejestr trzymaj **poza backupem, repozytorium, artefaktami CI i katalogiem przywracanym**. Nie używaj klucza przeglądarki, TOTP, tokenu API ani poświadczeń C++ jako klucza HMAC.

Kolejność operatora na odizolowanym hoście:

1. Utwórz raz pusty rejestr przez `init-ledger --ledger /secure/trust/accepted-pairs --ack-isolated --ack-stopped`. Nie inicjalizuj go ponownie po awarii; odtwórz niezależny, prawdziwy rejestr.
2. Po sparowaniu SQL i pięciu plików użyj `sign --pair-directory /secure/offline/pair --auth-directory /secure/auth --trusted-key /secure/trust/key --ack-isolated --ack-stopped`.
3. Wykonaj niezmieniający danych `verify` z `--mariadb-dump`, `--private-snapshot`, `--pair-directory`, `--auth-directory`, `--trusted-key`, `--expected-key-id`, `--commit-sha`, `--ledger` oraz `--ack-isolated`.
4. Dopiero po zgodzie OWNER i zatrzymaniu zapisów zastosuj `accept` z tymi samymi argumentami oraz `--ack-stopped`. Rejestr zostanie zapisany i zsynchronizowany; **ta sama kopia nie może być ponownie zatwierdzona**.

### Przykład poleceń po standardowym snapshot i `stage1_recovery_bundle.py pair`

```sh
# Each of /secure/trust and /secure/auth must already exist, owner-only (0700).
# /secure/trust/key is an independently provisioned 32-byte file (0600).
cmake --build build --target beta08_recovery_auth
./build/beta08_recovery_auth init-ledger --ledger /secure/trust/accepted-pairs --ack-isolated --ack-stopped
./build/beta08_recovery_auth sign --pair-directory /secure/offline/pair --auth-directory /secure/auth --trusted-key /secure/trust/key --ack-isolated --ack-stopped
./build/beta08_recovery_auth verify --mariadb-dump /secure/offline/state.sql --private-snapshot /secure/offline/snapshot --pair-directory /secure/offline/pair --auth-directory /secure/auth --trusted-key /secure/trust/key --expected-key-id INDEPENDENTLY_PINNED_32_HEX_KEY_ID --commit-sha EXACT_40_HEX_SHA --ledger /secure/trust/accepted-pairs --ack-isolated
# Only after independent Owner approval, use 'accept' with --ack-stopped
# immediately before a fresh isolated restore; this consumes the pair once.
```

Verify nie importuje SQL, nie zmienia kopii ani rejestru. Accept dopisuje digest pod exclusive file lock i fsync, odrzucając replay oraz brakujący/uszkodzony rejestr. Nieznany key ID, zły format, zmieniona para SQL/private, naruszony MAC i ponowne użycie fail closed. Uprzywilejowany operator kontrolujący klucz i rejestr może fałszować lub usuwać dowody; konieczny niezależnie zachowany trust anchor.

HMAC jest współdzielonym kluczem symetrycznym, a nie niezaprzeczalnym podpisem konkretnego operatora. Opcja detached Ed25519 z osobnym kluczem publicznym wymagałoby odrębnie zatwierdzonego zarządzania kluczami i ich unieważnianiem.

## 0.8.11 — pakiet i uruchamianie gatewaya bez `tsx`

- Historyczny pakiet testowy dpkg, dziś budowany poleceniem `beta_evidence deb-fixture`, otrzymał wariant `0.8.20+ci3` z dodatkową kontrolowaną awarię `postinst` **po rozpakowaniu**. GitHub-hosted Ubuntu musi pokazać rzeczywisty niekonfigurowany stan `dpkg` po postinst obok istniejącej awarii preinst/uszkodzonego archiwum, a potem jawnie ponownie zainstalować oryginalny `0.5.16+ci1` z dokładną wersją/hash binarium i niezmienionymi prywatnymi danymi. Nie włączamy usługi ani nie publikujemy pakietu produkcyjnego.
- `npm run build:remote:ci` bundluje TypeScript do `dist/remote-main.mjs` z przypiętą bezpośrednią devDependency esbuild; przykład jednostki nie zależy już od deweloperskiego loadera tsx. Próbne środowisko CI kopiuje tylko JS i npm lock do izolowanego katalogu, wykonuje `npm ci --omit=dev` i sprawdza rozruch oraz restart lokalnego gatewaya na fikcyjnym gnieździe Unix i pięciu syntetycznych plikach. W instalacji nie powinno być `tsx`, TypeScript ani esbuild. CI nie instaluje ani nie włącza jednostki. Produkcyjna instalacja, własność i systemd wymagają osobnego przeglądu przed prawdziwą instalacją.

## 0.8.12 — sprawdzenie po cofnięciu pakietu

Po rzeczywistym downgrade `dpkg` ponownie zweryfikuj dopasowany SQL i pięć magazynów opcjonalną niezależną bramką HMAC, uruchom rzeczywiste poprzednie binarium C++ i wykonaj odtworzenie do **nowej**, odizolowanej bazy i katalogu. Sprawdź schema-v11 i owner grants, status zablokowanego syntetycznego konta po restarcie, osobno otwórz Node TOTP/replay, odwołany passkey, audyt i limity prób; zużyty TOTP nie może zadziałać ponownie, odwołany passkey pozostaje odwołany i zakaz ponownego przyjęcia użytego manifestu. Nie przywracaj starej sesji przeglądarki ani uprawnień ze snapshotu sprzed cofnięcia. Zachowane szersze regresje Chromium WebAuthn i wygasłych sesji są obowiązkowe. Testy przeglądarkowego logowania do poprzedniej binarki i natychmiastowego odwołania aktywnej sesji nie są tu dowiedzione i wymagają osobnego zatwierdzonego scenariusza.

## Zasada zakończenia

CI wyłącznie **GitHub-hosted Ubuntu 22.04/24.04/26.04** na jednym dokładnym SHA, w tym C++, WebAdmin/Chromium, bezpieczeństwo, CodeQL, MariaDB, pakiety i rollback. Po commit/push i wystartowaniu CI **natychmiast zakończ działanie bez oczekiwania na wyniki**. `CI pending` nie oznacza akceptacji. Bez zmiany `main`, wdrożenia, tagu, publikacji pakietu i Etapu IV.

Lokalne kontrole obejmują Python recovery/auth/package unit i Node TypeScript/private-store. Runtime-only smoke zależy od gniazd Unix, musi przejść na hosted Ubuntu wraz z realnym MariaDB/dpkg/C++ oraz Chromium/CodeQL/sanitizer. Zapisać dokładny końcowy SHA i linki workflow w PR #241; bez prywatnych runnerów, Debian/Xeon i akceptacji z pending. [Oryginał EN/US](../us/BETA_0.8_STAGE_III.md).
