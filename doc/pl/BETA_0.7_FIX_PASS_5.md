# Beta 0.7 — Fix Pass 5, Etap V (0.7.17–0.7.20)

**24.11.2026 — przekazanie poprawek, bez akceptacji.** [Issue #238](https://github.com/adrianf87/dc24h.eu-high-starter/issues/238), jeden roboczy [PR #239](https://github.com/adrianf87/dc24h.eu-high-starter/pull/239), gałąź `beta-0.7.x-stage-full`. Dokładny SHA i linki do CI są zapisywane w komentarzu do zadania/PR po wypchnięciu zmian. **NO-GO** dla ready-for-review, merge, tagowania, wydania, wdrożenia i akceptacji bezpieczeństwa przez Ownera.

## Przegląd i naprawy

1. **0.7.17 — benchmarki:** wcześniejsza bramka ufała liczbom p50/p95/p99 bez możliwości ponownego wyliczenia. Pomiary ADC, ADCS i prywatnego HTTPS przekazują teraz tylko posortowane czasy poprawnych żądań (bez danych klientów), a walidator wylicza percentyle od nowa, wymaga dokładnie trzech okien po 32 próbki ADC/ADCS lub po 8 próbek HTTPS i sprawdza pomiar CPU oddzielnie dla C++/Node/Apache i zgodność sumy CPU z agregatem. Testy negatywne odrzucają sfałszowane percentyle, brakujące próbki i sprzeczne CPU, wartości ujemne/nieskończone/NaN oraz zmienione rozmiary obciążenia.
2. **0.7.18 — przeciążenie/drain:** istniejące realne testy sprawdzają handshake TLS, powolnych odbiorców, burst admission, zablokowany bufor wyjściowy, reconnect i SIGTERM. Dotychczasowa bramka JUnit odrzuca brakujące, zduplikowane, pominięte i przekraczające 240 s przypadki. Nie stwierdzono nowej awarii w samym kodzie reaktora podczas przeglądu statycznego. Końcowa bramka wymaga teraz kompletnych nazw przypadków CTest i każdego czasu w granicy 240 sekund, budżetu końcowego i flagi zanonimizowanego dowodu, nie tylko ogólnego Boolean `all_required_fault_cases_passed`. Dodano syntetyczne testy brakujących przypadków i przekroczenia budżetu.
3. **0.7.19 — supply chain:** kontrola akcji GitHub pomijała `.yaml`, obejmowała tylko `.yml`; rozszerzono ją o obie postaci. Dodano weryfikację zgodności nazwy i wersji root `package.json`/`package-lock.json`, odmowy nieprzypiętych Actions w obu rozszerzeniach, sumy SHA-256 pliku lock i struktury i liczby hashy integralności SBOM npm. Bramka porównuje SHA-256 bezpośrednio z lockfile checkout.
4. **0.7.20 — kwalifikacja:** raport z pustymi profilami pomiarów i fikcyjną listą awarii mógł wcześniej przejść walidację pól. Bramka wymaga dokładnych sum żądań w trzech oknach, z góry zadanych numerycznych budżetów, zerowych błędów, flag PASS dla każdego profilu, czasów wymaganych zestawów awarii oraz zgodności npm package/lock 0.7.20 i digestu lock. Dołączono testy odmowy dla takich fałszywie zielonych raportów.

## Powtarzalne kontrole lokalne

- `ctest --test-dir build -R '^beta\.07\.ubuntu\.perf\.matrix

- Uruchamiać pełną macierz **wyłącznie na GitHub-hosted Ubuntu 22.04/24.04/26.04** z końcowego SHA, na odizolowanych sztucznych danych. Testy lokalne walidatorów nie dowodzą wyniku testów usługi, WebAuthn, ASan/UBSan, CodeQL, systemd, rollback `.deb` i odtworzenia SQL + pięciu plików.
- Porównać rzeczywiste zadania, run ID, ich SHA, wyniki i pochodzenie artefaktów z GitHub Actions. Nie zatwierdzać wyniku `pending`, `skipped`, `failed`, innego SHA ani ręcznie sporządzonego zielonego manifestu.
- Wyniki ADC/ADCS/HTTPS dotyczą różnych kosztów uwierzytelniania, nie są porównywalną przepustowością ani deklaracją SLA dla Debian/Xeon. Bramka 240 sekund nie dowodzi pełnej odporności na DoS.
- Przy awarii któregokolwiek testu CI kolejna naprawa wymaga nowego polecenia Ownera. Nie wykonywać merge, publikacji pakietu ani wdrożenia.

### Pozostałe granice dowodowe

Próbki opóźnień i syntetyczne dowody wykrywają wewnętrzne sprzeczności, nie dowodzą, że autor rzeczywiście przeprowadził pomiar. Osobno uwierzytelnić pochodzenie jobów i artefaktów względem Actions oraz SHA. Trzy transporty mają odmienne koszty, w tym password+TOTP dla HTTPS. Zewnętrzny budżet 240 s to obwiednia CI; wewnętrzne kontrole socketów, pamięci i drain są w realnych process tests. Nie stanowi to kompletnej oceny sanitizerów.

Podzbiór npm lock nie jest pełnym SBOM C++/pakietów OS ani zastępstwem dla CodeQL, przeglądu advisory i weryfikacji obrazu Ubuntu. Skrypty nie uwierzytelniają kryptograficznie manifestu offline wydania. Nadal obowiązują odbiór Ownera, dowody wszystkich etapów/Fix Passów, uwierzytelnienie końcowych runów i osobne polecenie merge. W tej jednostce nie ma środowisk Debian, prywatnego Xeona ani produkcji.

**Zasada Ownera:** po commicie/push i uruchomieniu CI zakończyć pracę od razu; nie czekać na wyniki. Status pozostaje **NO-GO** do osobnej akceptacji.
 --output-on-failure`
- `python3 -m unittest discover -s tests -p beta07_bounded_fault_gate_tests.py`
- `ctest --test-dir build -R '^beta\.07\.supply\.chain

- Uruchamiać pełną macierz **wyłącznie na GitHub-hosted Ubuntu 22.04/24.04/26.04** z końcowego SHA, na odizolowanych sztucznych danych. Testy lokalne walidatorów nie dowodzą wyniku testów usługi, WebAuthn, ASan/UBSan, CodeQL, systemd, rollback `.deb` i odtworzenia SQL + pięciu plików.
- Porównać rzeczywiste zadania, run ID, ich SHA, wyniki i pochodzenie artefaktów z GitHub Actions. Nie zatwierdzać wyniku `pending`, `skipped`, `failed`, innego SHA ani ręcznie sporządzonego zielonego manifestu.
- Wyniki ADC/ADCS/HTTPS dotyczą różnych kosztów uwierzytelniania, nie są porównywalną przepustowością ani deklaracją SLA dla Debian/Xeon. Bramka 240 sekund nie dowodzi pełnej odporności na DoS.
- Przy awarii któregokolwiek testu CI kolejna naprawa wymaga nowego polecenia Ownera. Nie wykonywać merge, publikacji pakietu ani wdrożenia.

**Zasada Ownera:** po commicie/push i uruchomieniu CI zakończyć pracę od razu; nie czekać na wyniki. Status pozostaje **NO-GO** do osobnej akceptacji.
 --output-on-failure`
- `ctest --test-dir build -R '^beta\.07\.release\.candidate\.gate

- Uruchamiać pełną macierz **wyłącznie na GitHub-hosted Ubuntu 22.04/24.04/26.04** z końcowego SHA, na odizolowanych sztucznych danych. Testy lokalne walidatorów nie dowodzą wyniku testów usługi, WebAuthn, ASan/UBSan, CodeQL, systemd, rollback `.deb` i odtworzenia SQL + pięciu plików.
- Porównać rzeczywiste zadania, run ID, ich SHA, wyniki i pochodzenie artefaktów z GitHub Actions. Nie zatwierdzać wyniku `pending`, `skipped`, `failed`, innego SHA ani ręcznie sporządzonego zielonego manifestu.
- Wyniki ADC/ADCS/HTTPS dotyczą różnych kosztów uwierzytelniania, nie są porównywalną przepustowością ani deklaracją SLA dla Debian/Xeon. Bramka 240 sekund nie dowodzi pełnej odporności na DoS.
- Przy awarii któregokolwiek testu CI kolejna naprawa wymaga nowego polecenia Ownera. Nie wykonywać merge, publikacji pakietu ani wdrożenia.

**Zasada Ownera:** po commicie/push i uruchomieniu CI zakończyć pracę od razu; nie czekać na wyniki. Status pozostaje **NO-GO** do osobnej akceptacji.
 --output-on-failure`
- `python3 -m unittest discover -s tests -p stage4_perf_probe_tests.py`
- `git diff --check`

W historycznym przekazaniu wszystkie wymienione kontrole syntetyczne/offline przeszły przed commitem. Nie zastępują wykonania C++/browser/ADC/ADCS na hostowanych Ubuntu, sanitizerów, CodeQL, downgrade pakietu i zgodnego odtworzenia SQL + pięciu plików. Nie przypisuje się tutaj wyniku nowemu head.

## Procedura dalsza

- Uruchamiać pełną macierz **wyłącznie na GitHub-hosted Ubuntu 22.04/24.04/26.04** z końcowego SHA, na odizolowanych sztucznych danych. Testy lokalne walidatorów nie dowodzą wyniku testów usługi, WebAuthn, ASan/UBSan, CodeQL, systemd, rollback `.deb` i odtworzenia SQL + pięciu plików.
- Porównać rzeczywiste zadania, run ID, ich SHA, wyniki i pochodzenie artefaktów z GitHub Actions. Nie zatwierdzać wyniku `pending`, `skipped`, `failed`, innego SHA ani ręcznie sporządzonego zielonego manifestu.
- Wyniki ADC/ADCS/HTTPS dotyczą różnych kosztów uwierzytelniania, nie są porównywalną przepustowością ani deklaracją SLA dla Debian/Xeon. Bramka 240 sekund nie dowodzi pełnej odporności na DoS.
- Przy awarii któregokolwiek testu CI kolejna naprawa wymaga nowego polecenia Ownera. Nie wykonywać merge, publikacji pakietu ani wdrożenia.

**Zasada Ownera:** po commicie/push i uruchomieniu CI zakończyć pracę od razu; nie czekać na wyniki. Status pozostaje **NO-GO** do osobnej akceptacji.

[Oryginał EN/US](../us/BETA_0.7_FIX_PASS_5.md).
