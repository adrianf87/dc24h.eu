# Beta 0.4.13–0.4.16 — etap IV: przegląd kandydata do wydania

Zakres [Issue #223](https://github.com/adrianf87/dc24h.eu-high-starter/issues/223): jedna gałąź `beta-0.4.13-0.4.16-stage4`, cztery kolejne patche i jeden PR do `main`. Kandydat **nie jest zgodą na wdrożenie**. Nie scalać automatycznie, nie włączać publicznego WebAdmin i nie zmieniać produkcyjnego serwera.

| Patch | Zmiana | Granica weryfikacji |
| --- | --- | --- |
| beta-0.4.13 | Negatywne testy WebAuthn, własności klucza, replay, CSRF, Origin oraz uprawnień. | Automatyczne testy nie zastępują niezależnego audytu. |
| beta-0.4.14 | Ograniczony, ręcznie uruchamiany pomiar ADC/ADCS, WebAdmin HTTPS i prywatnego API. | [Procedura pomiarowa PL](BETA_0.4_STAGE_IV_PERFORMANCE.md). Na Debianie 13: **NOT MEASURED**. |
| beta-0.4.15 | Bezpieczna kopia, kontrola integralności i odtworzenie prywatnych plików do nowego katalogu. | [Procedura odtwarzania PL](BETA_0.4_STAGE_IV_RECOVERY.md). MariaDB, awarie i RPO/RTO na serwerze docelowym: **NOT MEASURED**. |
| beta-0.4.16 | Spójne wersje, kontrole wydania, dokumentacja, lista zagrożeń i ręczna decyzja. | Niezależny przegląd: **PENDING**. |

Nie zmieniono C++20/ADC/ADCS, schematu MariaDB **v11**, publicznego Apache ani granicy `127.0.0.1` prywatnej bramy. WebAdmin to React + TypeScript + Vite; logowanie passkey nadal wymaga hasła. Bez nowej migracji SQL i bez zdalnych poleceń zarządzania hubem.

### Szczegółowy zakres i niezmienniki bezpieczeństwa

- 0.4.13: negatywne asercje i rejestracja WebAuthn dla Origin, RP ID, UP/UV, niezgodności challenge/ceremonii, poświadczeń między kontami i replay; odmowa zmiany urządzeń i rejestracji przeglądarkowej. Fixture dowodzą określonych odmów, nie są pentestem ani niezależnym audytem.
- 0.4.14: ograniczony probe, jawne opt-in, wyłącznie loopback i autoryzowany read-only API. CPU/RAM, throughput, p95/p99, błędy i MariaDB na docelowym Debianie 13 pozostają NOT MEASURED.
- 0.4.15: negatywne testy korupcji i symlinków; odtworzenie wyłącznie do nowego prywatnego katalogu.
- 0.4.16: zgodność metadanych wydania, dokumentacja EN/US i PL, kontrole niezmiennych prywatnych granic i przejrzana lista GO/NO-GO.

Uwierzytelnianie, konta, granty i autoryzacja pozostają po stronie C++. Node jest wyłącznie loopback, opcjonalnie za ręcznie skonfigurowanym Apache2 HTTPS localhost. Brak zapisu kluczy prywatnych przez aplikację w przeglądarce, nowych operacji hub-control, publicznego WebAdmina i instalacji produkcyjnej. Hasło+TOTP lub hasło+passkey; nie jest to logowanie bezhasłowe. Ubuntu 22.04/24.04/26.04 to CI; Debian 12/13 to osobny odbiór operatora. CI Ubuntu nie potwierdza wydajności, zaufania TLS, hardeningu jednostki, odporności ani odtwarzania na docelowym hoście.

## Kolejność akceptacji

1. Zanotuj SHA PR. **Czekaj na zakończenie wszystkich zadań CI dla aktualnego SHA**: C++ Debug/Release Ubuntu 22.04, 24.04, 26.04, WebAdmin, sanitizery oraz wymagany test zbiorczy. Uwzględnij CodeQL. Po poprawce błędu licz wyniki od nowego SHA.
2. Sprawdź testy negatywne uwierzytelniania, uprawnień, sesji, HTTPS i integralności audytu. Zapisz linki do wyników bez danych wrażliwych.
3. Zleć niezależny przegląd bezpieczeństwa. Odnotuj uwagi i ich usunięcie.
4. Na **odizolowanym serwerze testowym** Debian 13 (Intel Xeon D-1521, 8 × 2,7 GHz, RAM 31 997 MiB) z osobną bazą testową wykonaj pomiary wydajności oraz próbę awarii MariaDB, restartów Apache2/bramy/huba, odtworzenia i wycofania aktualizacji. Kontroluj sumy, logi i integralność bazy; zanotuj RPO i RTO. Przed dotknięciem produkcji wymagana jest osobna zgoda.
5. Drugi operator i właściciel projektu muszą zaakceptować dowody oraz ryzyka. Zielone CI samo w sobie **nie** uprawnia do scalenia ani publicznego wdrożenia.

Doprecyzowanie bramek: przypnij dokładny SHA i PR; trwające lub anulowane kontrole nie są PASS. Sprawdź CMake/CTest, testy Node, produkcyjny build WebAdmin, integrację przeglądarkową, audyt zależności i negatywne przypadki TLS hostname/Origin, CSRF, błędnych poświadczeń, replay, korupcji prywatnego audytu i cofania autoryzacji. Archiwizuj nazwy, wyniki i linki do testów, bez tokenów i prywatnego stanu.

Niezależny recenzent ocenia uwierzytelnianie, odzyskiwanie urządzeń, wygasanie/unieważnienie sesji, dostęp MariaDB, granicę Apache2 TLS/loopback, plik limitów i trwałość audytu. Odnotuj ustalenia i ich właścicieli; poprawki wracają przez CI. Po próbie odzyskiwania powtórz negatywne testy autoryzacji. PR i issue pozostają otwarte do zebrania wszystkich blokujących dowodów i zgody właściciela.

## Rejestr decyzji

- Pełne CI najnowszego SHA: **PENDING**
- Audyt niezależny: **PENDING**
- Debian 12/13 — zgodność i procedury operacyjne: **PENDING**
- Wydajność CPU/RAM, opóźnienia, błędy, MariaDB: **NOT MEASURED**
- Odtwarzanie MariaDB, spójna kopia prywatna, RPO/RTO i rollback: **NOT MEASURED**
- Decyzja: **NO-GO** do chwili dostarczenia dowodów i ręcznego zatwierdzenia.

Dokumentacja techniczna i lista ryzyk: [EN/US](../us/BETA_0.4_STAGE_IV.md).

## Rejestr ryzyka kandydata — stan początkowy

| Ryzyko / dowód | Stan | Wymagane działanie właściciela |
| --- | --- | --- |
| Wydajność i pojemność hosta | NOT MEASURED | Izolowane obciążenie, p50/p95/p99, błędy, CPU, RSS i baza; ustalić progi |
| Rzeczywista awaria MariaDB, restarty i rollback | NOT MEASURED | Jednorazowa próba awarii, weryfikacja odtworzenia, spójności i RPO/RTO |
| Niezależny przegląd bezpieczeństwa | PENDING | Uzyskać przegląd i usunąć ustalenia |
| Zgodność Debian 12/13 | PENDING | Dokładne środowisko i podpisane dowody operatora |
| Kompletne CI najnowszego head | PENDING aż do wyników GitHub | Zachować linki zadań, ukończyć wymagane bramki |
| Publiczny WebAdmin i produkcja | NOT AUTHORIZED | Osobna pisemna zgoda i aktualizacja modelu zagrożeń |

## Ręczny rejestr akceptacji (nie wypełniać z góry)

- SHA kandydata / PR / wymagane kontrole i czasy ukończenia: **PENDING**
- Niezależny recenzent, data, istotność ustaleń i naprawy: **PENDING**
- Host testowy Debian 13, operator, konfiguracja i załączniki: **PENDING**
- Zatwierdzone progi wydajności i zebrane metryki: **NOT MEASURED**
- Zweryfikowany restore MariaDB/prywatnego stanu, RPO/RTO i rollback: **NOT MEASURED**
- Pozostałe ryzyka, drugi operator i decyzja właściciela: **PENDING — NO-GO**

Bramka wydania pozostaje niezaliczona operacyjnie do niezależnego odbioru wszystkich blokujących dowodów. Wersja `beta-0.4.16` oznacza wyłącznie historyczny stan kodu rozwojowego, a nie gotowość produkcyjną.
