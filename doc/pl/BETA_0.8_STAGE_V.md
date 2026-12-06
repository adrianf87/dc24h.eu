# Beta 0.8.17–0.8.20 — Etap V: dowody CI i instrukcja Ownera

**Status: NO-GO.** Wspólna gałąź `beta-0.8.x-stage-full`, roboczy [PR #241](https://github.com/adrianf87/dc24h.eu-high-starter/pull/241), [zadanie #240](https://github.com/adrianf87/dc24h.eu-high-starter/issues/240). Zakończenie kodowania nie jest akceptacją bezpieczeństwa, wydania, produkcji ani merge. Jednostka pracy 5; Etapy I–IV nie są automatycznie przyjęte. Osobno pozostaje pięć Fix Passów i decyzja Właściciela.

## Etap V — zakres i ograniczenia

1. **0.8.17 — autentyczne CI:** nowy `scripts/beta08_github_evidence.py` pobiera wyniki bezpośrednio z API GitHub przy użyciu tokenu tylko do odczytu. Wymaga jednego końcowego SHA, najnowszego wymaganego PR run na zatwierdzonej gałęzi, właściwej próby wykonania, kompletnej niepominiętej macierzy GitHub-hosted i digestów SHA-256 z metadanych GitHub dla niewygasłych redagowanych artefaktów. Odrzuca wcześniejsze zielone wyniki, gdy najnowszy przebieg jest nieudany/oczekujący. Brak digestu, wrong attempt/SHA, skipped, nowszy failed lub etykiety prywatnego runnera oznaczają fail closed. Wyjście: tylko run ID, attempts, allowlisted nazwy artefaktów i hashe, bez tokenów i surowych logów. Testy syntetyczne nie dowodzą zakończenia faktycznych workflow.
2. **0.8.18 — benchmarki:** trzy okna na obraz, ADC/ADCS 32 żądania przy współbieżności 4; HTTPS hasło+TOTP 8 przy współbieżności 2. Ponownie wyliczane są p50/p95/p99/RPS z liczbowych próbek, a SHA źródła, kompilator/Node, wersja Ubuntu i lockfile są związane skrótami. Limity p99: ADC 500 ms, ADCS 1000 ms, HTTPS 2000 ms. To **nie są porównywalne** wydajnościowo protokoły ani produkcyjne SLA.
3. **0.8.19 — testy negatywne:** na GitHub-hosted Ubuntu 24.04 dodano TSAN dla parsera/sieci/zabezpieczeń oraz Clang/libFuzzer parsera ADC (seed 424242, 1024 przebiegi, maks. 4096 bajtów, 5 s na wejście, 512 MiB RSS, 180 s łącznie). Niepowodzenie, brak kompilatora, problem środowiska TSAN lub pominięty przypadek to **brak zaliczenia**, nie wynik zielony. Dotychczasowe ASan/UBSan, TLS half-open, slow-reader, SIGTERM/drain i recovery nadal obowiązują.
4. **0.8.20 — kandydat:** C++/Node/React WebAdmin/npm package+lock, aktywne asercje wersji, README i changelog wskazują `beta-0.8.20`; dochodzi audyt **wszystkich** zależności npm — również TypeScript/Vite/testowych — oraz weryfikacja 26 raportów z trzech Ubuntu i TSAN/fuzz. Nie tworzymy wyjątków dla nieprzejrzanych podatności high/critical. Bramka offline wciąż wymaga późniejszej autentykacji GitHub API i zgody Ownera.

### Szczegółowa bramka dowodów 0.8.17

Wymagane workflow: C++/WebAdmin/sanitizer na 3 Ubuntu, izolowany VM na 3 Ubuntu, CodeQL na 3 Ubuntu oraz TSAN/fuzz Ubuntu 24.04. Weryfikator korzysta z GitHub REST API po zakończeniu workflow; nie jest kryptograficznie niezależny od GitHub ani posiadacza tokenu. Nie przedstawiać ręcznie skonstruowanego zielonego manifestu jako odbioru. Fix Pass 5 sprawdza aktualny ref przed/po przetwarzaniu, odrzuca obcą gałąź, odtworzony czas utworzenia i duplikat ID; weryfikacja ZIP/JSON wymagana osobno.

### 0.8.18 — dokładne obwiednie transportów

| Transport | Żądania/okno | Współbieżność | Limit p99 | Minimalny udany RPS |
| --- | ---: | ---: | ---: | ---: |
| ADC loopback | 32 | 4 | 500 ms | 2.0 |
| ADCS zweryfikowany TLS | 32 | 4 | 1000 ms | 2.0 |
| Prywatny HTTPS hasło+TOTP | 8 | 2 | 2000 ms | 0.2 |

Po trzy okna na każdy obraz. `beta08_transport_evidence.py` przelicza percentyle i throughput z pierwotnych liczbowych okien przez ścisłą bramkę beta-0.7 i wymaga równości z podsumowaniem. Wiąże źródłowy SHA, obraz Ubuntu, build Release, wersję kompilatora/Node, SHA-256 lockfile, hashe wejść i digest uprzednio ustalonej polityki. Brakujące, niefinitywne lub zmienione wartości odpadają. Artefakt nie zawiera poświadczeń, actor/IP ani surowych odpowiedzi HTTP.

### 0.8.19 — ograniczone zasoby i sanitizery

`beta08-hardening.yml`: obowiązkowy TSAN Ubuntu 24.04 dla C++ parser/network/security unit targets. Niezgodny runtime, unsupported suppression, brak JUnit lub finding oznacza failed/blocked. Osobny Clang coverage-guided libFuzzer testuje ADC frame parsing i stream decoding na syntetycznych seedach. Publikowany tylko ograniczony allowlisted summary udanego przebiegu, bez crash inputs/raw traces. Fix Pass 5 używa efemerycznej ograniczonej kopii seed, wycisza stdout, limit diagnostyki 1 MiB, usuwa prywatne crash artifacts; nadmierne wyjście blokuje smoke. Obowiązkowe są także blocked-output, restart, queue i recovery VM oraz ASan/UBSan C++. Krótkie testy nie dowodzą braku wszystkich wad parsera/współbieżności/wyczerpania.

### 0.8.20 — identyfikacja i audyt kandydata

Hosted WebAdmin zachowuje audyt production-only i dodaje drugi pełny audyt dev/build-chain. High/critical bez przeglądu, niepoprawne network output lub mismatched head blokują wynik. Raport tylko agregaty severity, digest lock i jawna pusta lista wyjątków; przypięte Actions, publiczny npm lock inventory, CodeQL i sanitizery pozostają niezależnie wymagane. Fix Pass 5 wymusza dokładne wywołanie pełnego audytu przez samą bramkę; dostarczony przez caller JSON production-only nie jest dowodem. Aktywny incident journal fixture i bramka metadanych zgodne z beta-0.8.20.

`scripts/beta08_release_candidate_gate.py` sprawdza metadane plus 8 kategorii redagowanych dowodów × 3 Ubuntu oraz 2 wyniki hardening Ubuntu 24.04 (łącznie 26 raportów). Nawet pozytywny offline wynik zawiera `authenticated_github_api_verification_still_required=true` i `merge_authorized=false`. Osobna akceptacja Ownera wymaga rzeczywistego API dla końcowego SHA i korelacji pochodzenia artefaktów z dowodami wydania.

## Bezpieczna procedura operatora po zakończeniu CI

1. Sprawdź, że wszystkie workflow na **GitHub-hosted Ubuntu 22.04/24.04/26.04** dotyczą tego samego finalnego SHA. Nie zastępuj ich Debianem, prywatnym runnerem/Xeon ani fikcyjnym manifestem.
2. W wydzielonym katalogu, przy użyciu tokenu GitHub **tylko do odczytu Actions**, uruchom `beta08_github_evidence.py` z `--root`, `--sha` i `--output`. Skrypt czyta API i nie zapisuje tokenu. Nie dodawaj tokenów ani raportów zawierających wrażliwe dane do Git.
3. Potwierdź `completed/success` każdego wymaganego zadania, numer ostatniej próby, nazwę systemu Ubuntu oraz hash artefaktu. `pending`, `skipped`, `failed`, niezgodny SHA, brak digestu lub niemożliwy do uruchomienia TSAN/fuzz blokuje akceptację.
4. Pobierz wyłącznie oczyszczone artefakty i zestaw raportów dla wszystkich trzech Ubuntu. Zweryfikuj lokalnie `beta08_release_candidate_gate.py`, a także źródła i sumy npm, pomiary, czasy faultów, pakiet `.deb`, MariaDB v11 + pięć prywatnych plików oraz przebieg CodeQL/ASan/UBSan.
5. Przy przyszłym, osobno zatwierdzonym rollbacku: zatrzymaj wszystkich autorów zapisu, zachowaj sparowany SQL v11 i pięć plików (`mfa.json`, `replay.jsonl`, `audit.jsonl`, `passkeys.json`, `rate-limits.json`) z manifestem i sumami. Zweryfikuj preflight w **nowym** katalogu, nie nadpisuj istniejącego stanu, nie publikuj sekretów. Najpierw sprawdź odtwarzanie i autoryzację na odizolowanym hostowanym Ubuntu.

## Ryzyka do decyzji Ownera

- **C++ / konta:** wycofanie konta wymaga kontrolowanego restartu huba; brak gwarancji natychmiastowego unieważnienia sesji bez restartu.
- **Passkeys:** wirtualny Chromium nie certyfikuje prawdziwych kluczy i synchronizacji urządzeń.
- **Audyt:** limit 8 MiB i archiwizacja przy zatrzymanych zapisach muszą zachować łańcuch; brak audytu oznacza odmowę uwierzytelnienia, nie automatyczny reset.
- **Pakiet i recovery:** testowy `.deb`, lokalny runtime Node i offline SQL + pięć plików nie są sprawdzonym produkcyjnym rollbackiem ani gwarancją RPO/RTO.
- **Wydajność i bezpieczeństwo:** krótkie testy na Ubuntu nie dowodzą odporności na wszystkie ataki ani wydajności produkcyjnego Debian 13/Xeon. Nie ma zgody na publiczny WebAdmin, nowe uprawnienia ani wdrożenie.

### Dodatkowe nierozstrzygnięte granice

- Natywne DC++/AirDC++ niecertyfikowane; ncdc wyłącznie przypięte wersje.
- Pakiet/runtime: izolowany skompilowany Node i dpkg nie upoważniają do pakietowania produkcyjnego, migracji ani długotrwałego systemd.
- Pełne pochodzenie zależności: Action SHA i npm lock przypięte, Ubuntu apt zależy od disposable image, brak odrębnego niezmiennego OS SBOM.
- Post-merge scans: CodeQL/security na protected main nie jest potwierdzone przed osobno zatwierdzonym merge i weryfikacją main-head.
- Brak pełnej odporności na DoS, certyfikacji pojemności/availability i automatycznego grant/aktywacji operatora.

W późniejszej, osobno autoryzowanej kontroli użyć read-only `GITHUB_TOKEN` i polecenia `python3 scripts/beta08_github_evidence.py --root . --sha <full-sha> --output <private-redacted-report>` w tymczasowym katalogu. Nie commitować raportu/tokena. Po Fix Pass 1–5 powtórzyć exact-head weryfikację, dopiero jawne polecenie Ownera może oznaczyć PR ready i dopuścić merge protected main.

**Instrukcja Ownera:** po zapisie commita i uruchomieniu CI **zakończyć działanie natychmiast, bez czekania na wyniki**. Etap V pozostaje `CI pending / NO-GO`, dopóki osobny przegląd nie potwierdzi pełnego finalnego SHA i wszystkich Fix Passów. Nie wykonywać merge, tagu ani wdrożenia.

**Uzupełnienie Fix Pass 5:** kontrola odrzuca stare zielone wyniki po zmianie HEAD, sprawdza próbę i czas pochodzenia artefaktów, uruchamia audyt npm z jawnym zakresem produkcyjnym i deweloperskim oraz ogranicza logi/ziarna fuzzingu. **Suma SHA-256 artefaktu pochodzi z metadanych API GitHub; sam ZIP nie jest tu pobierany i ponownie haszowany.** Osobny przegląd zawartości jest wymagany. [Pełny opis napraw i ryzyk](BETA_0.8_FIX_PASS_5.md).

[Oryginał EN/US](../us/BETA_0.8_STAGE_V.md).
