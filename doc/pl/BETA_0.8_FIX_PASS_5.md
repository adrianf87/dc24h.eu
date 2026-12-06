# Beta 0.8 — Fix Pass 5 / Etap V (0.8.17–0.8.20)

**Status: NO-GO / CI jeszcze niepotwierdzone.** Jedna gałąź `beta-0.8.x-stage-full`, jeden roboczy [PR #241](https://github.com/adrianf87/dc24h.eu-high-starter/pull/241), [Issue #240](https://github.com/adrianf87/dc24h.eu-high-starter/issues/240). Dokładny SHA po zapisie znajduje się w komentarzu przekazania PR. Bez zgody Ownera nie wykonuje się merge do `main`, tagu, wydania, migracji ani wdrożenia.

## Wykryte i naprawione w kodzie

1. **Zielone CI ze starego HEAD:** `beta08_github_evidence.py` odczytuje aktualny SHA gałęzi na początku i na końcu; odrzuca wcześniejsze, choć poprawne wyniki oraz zmianę gałęzi w trakcie kontroli.
2. **Pomylenie artefaktów z innej próby:** wymagana jest tożsamość gałęzi i SHA, niezmienny dodatni identyfikator artefaktu, unikalne nazwy i digesty GitHub SHA-256 i czas utworzenia w przedziale bieżącej próby zadań. Negatywne przypadki old-attempt i wrong-branch są w testach. Poprzedni filtr sprawdzał sufiks/run, nie przedział czasowy próby.
3. **Pominięty audyt devDependencies:** skrypt sam uruchamia dokładnie `npm audit --include=dev --include=prod --audit-level=high --json`; nie przyjmuje dostarczonego raportu udającego pełny audyt. Stdout trafia do ograniczonego prywatnego pliku tymczasowego, stderr jest wyciszony; brak ścieżki --omit=dev. Sprawdza obecność runtime i dev nodes w lockfile, odrzuca brakujące/nadmierne raporty, ogranicza prywatne dane audytu i nie eksportuje surowych poradników podatności.
4. **Niepełna wersja kandydata:** aktywny test Etapu IV `remote-incident-journal.test.ts` wskazuje teraz `beta-0.8.20`; osobna bramka kontroluje ten fixture i metadane dokumentacji, wychwyci powrót do `beta-0.7.20` i brak dowodu pełnego audytu.
5. **Zasoby fuzzingu:** poprzedni wrapper miał nieograniczone `capture_output=True`, a libFuzzer mógł zmienić katalog seed w checkout. Ograniczony korpus wejściowy jest kopiowany do katalogu tymczasowego; odrzucane są dowiązania i nadmierne pliki, limit pliku diagnostyki 1 MiB przez Linux `RLIMIT_FSIZE`, stdout jest wyciszony, osiągnięcie limitu blokuje wynik, a surowe dane awarii nie pozostają w repo. Syntetyczne testy nadmiernego wyjścia i symlinków kończą się fail closed.

## Granice i ryzyka Ownera

- API GitHub potwierdza metadane SHA-256, ale skrypt **nie pobiera archiwum ZIP i nie haszuje jego zawartości**. Wymagana jest osobna kontrola oczyszczonych raportów na końcowym SHA. Próba ingerencji po ostatnim odczycie gałęzi jest ryzykiem czasu kontroli.
- Wewnętrznie spójne fałszywe próbki wydajności nadal wymagają zaufania do faktycznego procesu pomiarowego w CI. Nie obiecywać wydajności, odporności DoS ani SLA dla produkcyjnego Debian/Xeon.
- TSAN/libFuzzer nie są zaliczone przez samo dodanie konfiguracji. Nieudane, niedostępne, pominięte i niezgodne środowiskowo testy oznaczają **blokadę**, nie sukces. Pozostałe obowiązkowe zadania na GitHub-hosted Ubuntu 22.04/24.04/26.04 również muszą zakończyć się pozytywnie na identycznym SHA.
- Zewnętrzne natywne DC++/AirDC++, prawdziwe/synchronizowane klucze WebAuthn, natychmiastowe wycofanie kont bez restartu, żywa atomowa kopia MariaDB v11 + pięciu prywatnych plików, limit audytu 8 MiB, pełny APT SBOM i produkcyjne RPO/RTO pozostają otwarte.

## Szczegółowe granice dowodowe i decyzje Ownera

- GitHub API jest korzeniem zaufania: wiąże dostarczone przez GitHub metadane SHA-256 z aktualną gałęzią, run/attempt, hostowanymi zadaniami i przedziałem czasu. Wynik jawnie zawiera `artifact_archive_contents_independently_verified=false`. Późniejszy przegląd Ownera pobiera i bezpiecznie sprawdza tylko oczekiwane zanonimizowane raporty oraz porównuje zawartość ze źródłem.
- Syntetyczne p50/p95/p99/RPS sprzeczne z wejściowymi oknami liczbowymi lub z góry określonymi budżetami trzech okien nie mogą przejść. Wewnętrznie spójny sfałszowany pomiar nadal zależy od zaufanego joba, nie jest niezależnym poświadczeniem pomiaru fizycznego. ADC, ADCS i authenticated HTTPS nie są równoważnymi obciążeniami.
- TSAN i Clang/libFuzzer wymagają GitHub-hosted Ubuntu 24.04; C++ Debug/Release, ASan/UBSan, WebAdmin, CodeQL i disposable VM pozostają obowiązkowe na zadeklarowanych obrazach Ubuntu 22.04/24.04/26.04. Niewspierany runtime sanitizera, brak toolchain, crash lub skipped to blocker; lokalne testy wrappera nie dowodzą uruchomienia sanitizera.
- Slow reader, półotwarte TLS, SIGTERM/restart, ograniczone kolejki i postęp zdrowego peera muszą przejść na jednym SHA. Limit logu fuzz 1 MiB, RSS 512 MiB i wall cap 180 s nie dowodzą pełnej odporności na DoS.
- Dokładny audyt npm obejmuje runtime i build tooling bez wyjątków/waivers. Czas publikacji registry/advisory, opcjonalne pakiety platformowe, osobno zarządzane pakiety Ubuntu APT i kompletny niezmienny SBOM OS są poza kontrolą. Nieprzejrzane high/critical blokują akceptację.
- Żaden publiczny listener, grant operatora ani pakiet wdrożeniowy nie jest certyfikowany. Lokalnie wykonane negatywne fixture powtarza się w hosted CI. Później niezależnie zweryfikować końcowy SHA, próby zadań, artefakty i struktury wszystkich 26 raportów kandydata, wymagać wszystkich wcześniejszych Fix Passów oraz jawnej akceptacji Ownera. Nie akceptować pending/skipped/wrong-head ani lokalnie sfabrykowanego dowodu.

**Instrukcja:** po push/uruchomieniu CI zakończyć tę jednostkę pracy **bez czekania i bez odpytywania wyniku**. Zostawić PR #241 jako draft i osobno przeprowadzić akceptację Ownera dopiero po kompletnej walidacji finalnego HEAD. Nie zmieniać środowiska produkcyjnego ani oryginalnych prywatnych zasobów.

[Oryginał EN/US](../us/BETA_0.8_FIX_PASS_5.md).
