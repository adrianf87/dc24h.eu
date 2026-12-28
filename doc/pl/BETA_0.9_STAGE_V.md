# Beta 0.9.17–0.9.20 — Etap V: dowody i procedura Ownera

**Status: NO-GO.** Zmiany znajdują się na `beta-0.9.x-stage-full` w jednym roboczym [PR #243](https://github.com/adrianf87/dc24h.eu-high-starter/pull/243) dla [Issue #242](https://github.com/adrianf87/dc24h.eu-high-starter/issues/242). Kod i testy syntetyczne nie są akceptacją wydania. Nie scalać do chronionego `main`, nie tagować, nie publikować paczek, nie włączać operatorów ani nie wdrażać produkcyjnie bez osobnej zgody Właściciela.

Osobne poprawki na gałęzi `beta-0.9.x-stage-full-fix-pass`, w tym przegląd CI, wydajności, zależności i bramek RC, opisuje [Fix Pass CI/RC](BETA_0.9_CI_RC_FIX_PASS.md).

## Zakres

1. **0.9.17 — rzeczywiste artefakty ZIP:** skrypt `beta_github_evidence artifact` czyta z API GitHuba numer próby, aktualny SHA gałęzi/PR, zlecenia GitHub-hosted oraz metadane artefaktów. **Pobiera bajty ZIP** bez przekazania tokenu do serwera plików i porównuje ich SHA-256 z digestem GitHuba. Bez rozpakowania na dysk sprawdza dozwolone nazwy JSON, strukturę, SHA źródła, limity rozmiaru, symlinki, zip-slip, duplikaty i podejrzane pola prywatne. Stare raporty bez własnego SHA są jawnie liczone, nie certyfikowane osobno. Sprawdzanie `main` dopiero po osobno zatwierdzonym merge i nowych workflow.
2. **0.9.18 — Ubuntu i pakiety:** audyt zapisuje SHA-256 pełnej, ograniczonej listy zainstalowanych publicznych pakietów APT oraz wersje ośmiu krytycznych pakietów, GCC/Node/npm/CMake, sumę npm lock i przypięte Action SHA. Obowiązuje audyt npm produkcyjny **i dev**, CodeQL oraz odmowa przy high/critical. **To nie jest niezmienny snapshot repozytoriów APT ani pełny SBOM systemu.**
3. **0.9.19 — granice testowe:** TSAN rozszerzony do 8 zestawów, ASan/UBSan obejmuje więcej przypadków parsera/routingu/tokenów, dwa niezależne fuzzery Clang/ASan po minimum 1024 przebiegi każdy. Na trzech obrazach GitHub-hosted Ubuntu 22.04/24.04/26.04 powtarzane są trzy osobne okna ADC/ADCS/prywatnego HTTPS i testy powolnych odbiorców, TLS, drenażu/restartu. Odmowa przy brakujących, pominiętych, błędnych lub nieograniczonych wynikach. **Nie są to pomiary SLA ani wydajności produkcyjnego Debiana/Xeona.**
4. **0.9.20 — kandydat:** wersje C++/Node/React/npm/aktywnych testów wskazują `beta-0.9.20`; nowa bramka sprawdza raporty każdego Ubuntu i TSAN/fuzz, ale zawsze pozostaje `NO-GO` bez osobnej zgody Ownera. Historyczne testy poprzednich wersji zachowują swoje oryginalne oczekiwania.

## Szczegółowe wymagania dowodowe 0.9.17–0.9.20

### 0.9.17 — weryfikacja bajtów artefaktów

`beta_github_evidence artifact` wymaga aktualnego head PR #243 (lub head main dopiero po osobnej zgodzie), najnowszych udanych prób, pełnej niepominiętej matrycy GitHub-hosted z etykietami Ubuntu 22.04/24.04/26.04, odrębnych ID artefaktów, przedziałów czasowych zadań i poprawnej gałęzi/zdarzenia.

Przekierowanie REST ZIP jest śledzone bez przekazywania bearer token do podpisanego URL object storage. Obowiązują limity pobierania, limity pojedynczego wpisu i sumy dekompresji, kontrola ścieżek, nazw, dowiązań, duplikatów, szyfrowania i współczynnika kompresji oraz UTF-8/JSON/schema/source-head. Pole `legacy_reports_without_embedded_sha` liczy starsze raporty powiązane tylko z uwierzytelnionym zadaniem. Nie są indywidualnie podpisane.

Korzeniami zaufania nadal są API, posiadacz tokenu, środowisko CI i digest GitHub. Nie jest to dowód autentyczności prywatnego stanu produkcyjnego, urządzenia fizycznego ani decyzji Ownera. Spójność wewnętrzna nie dowodzi pomiaru rzeczywistego. Błąd digestu ZIP blokuje nawet przy success w metadanych. Obecny weryfikator C++ porównuje obraz Ubuntu z nazwą archiwum i zapisuje sumy SHA-256 wpisów JSON obok identyfikatorów przebiegu i próby. Po przekazaniu wyniku weryfikatora bramka offline porównuje z tymi sumami oryginalne bajty lokalnych raportów.

C++/WebAdmin, izolowane Ubuntu VM, CodeQL i TSAN/fuzz mają push: main; dopiero przyszły osobny ręczny przegląd po autoryzowanym merge daje wyniki dla finalnego main.

### 0.9.18 — pochodzenie APT/build/npm

`beta_evidence beta09-os-provenance` kanonizuje ograniczony pełny inwentarz `dpkg-query` i jego SHA-256, osiem krytycznych pakietów C++/TLS/ncdc, digest i liczność przypiętych referencji Actions, npm-lock SHA-256 i wersje GCC/CMake/Node/npm. Bramka porównuje zgodne SHA, lock, kompilator/Node i digest APT w pomiarach tego samego zadania. Audyt produkcyjny i dev/build-chain npm, high/critical i inwentarz przypiętych Actions pozostają obowiązkowe.

Digest jednorazowego obrazu nie jest snapshotem mirror APT, inwentarzem hashy .deb, poświadczeniem podpisów, odtwarzalnym binarium kompilatora ani pełnym SBOM OS. Aktualizacje bezpieczeństwa i obrazy GitHub mogą zmieniać wersje; bramka odrzuca brakujące/niejednoznaczne wartości i rozbieżności, nie deklaruje pełnej reprodukowalności.

High Starter RC1 zapisywał osiem krytycznych pakietów. Weryfikacja historycznych archiwów akceptuje ten wykaz. Obecny natywny kolektor zapisuje również `libcurl4-openssl-dev`.

### 0.9.19 — ograniczone i osobno interpretowane dowody bezpieczeństwa

- TSAN na Ubuntu 24.04: z 3 do 8 zestawów C++ parser/network/ADC transfer/RCM/CTM/token/protocol; niekompatybilność runtime lub pominięcie/wyciszenie oznacza niezaliczoną bramkę.
- Dwa niezależne cele Clang/ASan libFuzzer: parser ramki/strumienia ADC i precyzyjnie fragmentowane wejście. Każdy: stały seed, minimum 1024 przypadki, maks. 4096 bajtów wejścia, RSS 512 MiB, timeout 5 s/wejście, 180 s wall, diagnostyka do 1 MiB, jednorazowe katalogi seed/crash. Łącznie 2048 przebiegów, bez przesyłania surowych wejść i śladów awarii.
- ASan/UBSan C++ Ubuntu 24.04 rozszerza parser, składnię, routing peer, tokeny, negocjację i network; CodeQL, C++ Debug/Release, WebAdmin/browser nadal obowiązkowe.
- Każde izolowane Ubuntu 22.04/24.04/26.04 przelicza trzy stałe liczbowe okna dla każdego ADC, ADCS i prywatnego HTTPS hasło+TOTP. p50/p95/p99, udane RPS, CPU/RSS oraz pięć ograniczonych przypadków slow-reader/TLS/drain/restart są powiązane z tożsamością kompilatora/Node/lock/APT. Fałszywy percentyl, nonfinite, nieudane żądanie, brak awarii testowej lub przekroczenie budżetu blokuje. Różne protokoły nie są porównywalnymi obciążeniami; brak SLA/pojemności Debian/Xeon i wyczerpującej certyfikacji DoS.

### 0.9.20 — bramka kandydata

C++ binary/API/controller, React/Node, npm package+lock, aktywne testy, README/changelog i przykładowa konfiguracja wskazują historyczne beta-0.9.20. `beta_evidence beta08-candidate` i legacy fixture zachowują własne stare wersje. `beta_evidence beta09-candidate` sprawdza metadane, sześć zanonimizowanych raportów na obraz Ubuntu i dwa rekordy TSAN/fuzz Ubuntu 24.04. Nawet przy zweryfikowanych ZIP zwraca `status: NO-GO`, `merge_authorized: false`, `production_deployment_authorized: false`.

## Bezpieczne przekazanie / przyszły rollback

1. Po push/uruchomieniu CI **zakończyć pracę bez czekania i bez odpytywania wyników**. W PR #243 zapisać finalny SHA. `pending`, `skipped`, `failed` i niezgodny SHA to blokada.
2. Dopiero później, osobnym poleceniem Właściciela, odczytać z API GitHuba kompletne workflow z bieżącego SHA i potwierdzić ZIP, raporty liczbowe oraz narzędzia. Nie dodawać tokenu ani prywatnych danych do Git.
3. Po zakończeniu workflow, z tokenem tylko do odczytu i tymczasowym katalogiem wyników:
   - `./build/beta_github_evidence artifact --root . --sha <full-branch-sha> --mode pr --output <private-report>`
   - Po osobno zatwierdzonym merge przyszły przegląd main używa `--mode main`.
   - Zachować oryginalne bajty zanonimizowanych raportów JSON z potwierdzonych ZIP. Dla każdego obrazu Ubuntu użyć archiwum VM oraz pliku `beta08-build-chain-audit.json` z archiwum audytu zależności. Uruchomić `/path/to/build/beta_evidence beta09-candidate --root /path/to/historical-beta-0.9.20 --reports <isolated-ubuntu-reports> --hardening <isolated-hardening-reports> --github <private-report> --output <private-NO-GO-report>`. Bramka offline nie jest poleceniem merge.
4. Rollback wymaga zatrzymania **wszystkich** procesów zapisujących; zachować zgodną parę SQL MariaDB v11 i pięć plików prywatnych (`mfa.json`, `replay.jsonl`, `audit.jsonl`, `passkeys.json`, `rate-limits.json`) z pełnym łańcuchem audytu. Sprawdzić manifest, HMAC/ledger jeśli zatwierdzone oraz prawa własności w **nowym pustym katalogu**. Nie nadpisywać oryginałów, nie resetować licznika MFA ani audytu.
5. Przed jakąkolwiek zmianą produkcyjną sprawdzić role/granty C++, wycofane konta po kontrolowanym restarcie, uwierzytelnianie TOTP/passkey, niezgodność starszej binarki i utrzymanie dziennika. Tymczasowy pakiet `.deb` i lokalny serwis nie dowodzą RPO/RTO ani gotowości produkcyjnej.

## Ryzyka wymagające decyzji Ownera

- Brak natychmiastowego live-refresh kont C++ bez zatwierdzonej architektury; restart nadal wyznacza granicę unieważnienia sesji.
- Brak zatwierdzonej trwałej autentyczności danych prywatnych po cold-start i migracji pięciu plików; eksperymentalny HMAC nie jest automatyczną ochroną produkcyjną.
- Brak fizycznego sprawdzenia DC++/AirDC++ i zsynchronizowanych kluczy WebAuthn; nie raportować ich jako certyfikowanych.
- Archiwizacja 8 MiB audytu i awaria ENOSPC blokują uwierzytelnianie; nie wolno usuwać historii dla przywrócenia zielonego statusu.
- Brak gwarancji atomowego backupu, produkcyjnego RPO/RTO, odporności na wszystkie ataki, stałości APT ani SLA.
- **Fix Passy 1–5 i niezależna walidacja GitHub-hosted Ubuntu na jednym końcowym SHA są nadal konieczne.** Wszystkie operacje merge, tagowania, wydania, migracji i wdrożenia wymagają osobnego polecenia Właściciela.

Dodatkowe granice: jednorazowy downgrade, odtworzony stan i skompilowany runtime nie dowodzą pełnego ponownego uwierzytelnienia hasło+TOTP/passkey w przeglądarce z rzeczywiście zainstalowanym historycznym binarium i systemd. TSAN/fuzz/ASan/UBSan/CodeQL oraz kontrola łańcucha dostaw wykrywają defekty, nie dowodzą ich braku. Sześciokomponentowy atomowy backup (MariaDB v11 i pięć prywatnych magazynów Node) nie wynika z offline HMAC. RPO/RTO pozostają niepotwierdzone. Żadna publiczna zmiana nasłuchu, zapis hub-control, migracja, tag, publikacja ani deployment nie jest zatwierdzona tym etapem.

[Oryginał EN/US](../us/BETA_0.9_STAGE_V.md).
