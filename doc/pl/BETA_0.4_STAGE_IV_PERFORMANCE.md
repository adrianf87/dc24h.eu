# Beta 0.4.14 — pomiary wydajności w Etapie IV

To instrukcja **ręcznych pomiarów na odizolowanej instalacji**, nie deklaracja przepustowości produkcyjnej. Brak dostępu do serwera docelowego Debian 13 Trixie (Intel Xeon D-1521, 8 wątków sprzętowych, 31 997 MiB RAM). Wszystkie rzeczywiste pomiary są oznaczone jako **NOT MEASURED**.

## Warunki pomiaru

1. Przygotuj osobną, usuwalną instalację Debian 13 z testową MariaDB, kontami testowymi, ADC/ADCS dostępnymi tylko po loopback oraz prywatnym Apache2 HTTPS. Nie używaj kont ani danych produkcyjnych. Nie udostępniaj WebAdmin publicznie.
2. Zapisz dokładny SHA, wersje systemu, jądra, kompilatora, C++/Node, MariaDB/Apache2, certyfikat CA, częstotliwość i governor CPU, dostępny RAM, limity workerów, ustawienia nasłuchu/certyfikatu oraz dokładny profil i czas obciążenia. Ustal progi akceptacji **przed** wykonaniem testów.
3. Wykonaj pomiar bezczynności, a następnie osobne, powtarzalne profile. Osobno zbieraj `systemd-cgtop`, `pidstat`, status MariaDB i liczniki sieciowe oraz CPU/RSS i błędy. Narzędzie odczytuje jedynie RSS przed/po z `/proc/PID/status`, nie maksymalne RSS i nie pełny monitoring hosta.
4. Dla prywatnego API przygotuj plik sesji o trybie `0600` w katalogu właściciela o trybie `0700`. Plik zawiera wyłącznie `dc24h_remote=<64 małe znaki szesnastkowe>`. Nigdy nie umieszczaj pliku, tokenu, ciasteczka ani prywatnej odpowiedzi w raporcie/CI. Po pomiarze usuń dane sesji.

Przykładowe polecenia na **odizolowanym serwerze docelowym**, z katalogu głównego repozytorium, z zatwierdzonym certyfikatem CA i rzeczywistymi lokalnymi portami:

```sh
./build/stage4_perf_probe --profile adc --port 411 --requests 100 --rate 5 --concurrency 2 --ack-isolated
./build/stage4_perf_probe --profile adcs --port 1511 --ca-file /private/localhost-ca.pem --requests 100 --rate 5 --concurrency 2 --ack-isolated
./build/stage4_perf_probe --profile webadmin --port 8443 --ca-file /private/localhost-ca.pem --requests 100 --rate 5 --concurrency 2 --ack-isolated
./build/stage4_perf_probe --profile api --port 8443 --ca-file /private/localhost-ca.pem --cookie-file /private/session-cookie --requests 50 --rate 2 --concurrency 2 --ack-isolated
```

Narzędzie dopuszcza wyłącznie `localhost`/`127.0.0.1`, wymaga `--ack-isolated`, ogranicza liczbę prób do 1000, tempo do 20/s, współbieżność do 8 i timeout do 5 s. ADC/ADCS wysyła wyłącznie początkowe `HSUP ADBASE ADTIGR` i wymaga poprawnej, kompletnej odpowiedzi `ISUP` z `ADBASE` (komunikat błędu ADC nie jest sukcesem); HTTPS pobiera stronę `/remote.html` o typie HTML, a API tylko autoryzowany, **odczytowy** `/remote/v1/summary` ze schematem JSON 1. Odmowa lub przeterminowana sesja to błąd, nie sukces. Walidacji TLS nie wolno wyłączać przez `--insecure`.

W Build 88 limit czasu ADC/ADCS obejmuje połączenie, negocjację TLS, wysłanie
żądania i odbiór odpowiedzi. Miernik prywatnego API akceptuje bieżący
identyfikator wersji `0.9.20-rc.2+build.88`.

JSON wynikowy zawiera opóźnienia p50/p95/p99, liczbę sukcesów/odmów, wskaźnik błędów, rzeczywistą przepustowość udanych żądań, upływ czasu i opcjonalne RSS. Zadany limit tempa rozpoczęcia żądań nie jest rzeczywistą przepustowością. Zapisz wyniki i obserwacje hosta w archiwum kandydata, bez tokenów, cookies, prawdziwego aktora, IP ani prywatnych odpowiedzi API, a następnie poproś drugiego operatora o niezależny przegląd.

| Wymagany izolowany pomiar | Stan | Dowód |
| --- | --- | --- |
| Start/odpowiedź protokołu ADC | NOT MEASURED | Operator docelowy dołącza raport |
| Start/odpowiedź ADCS z weryfikacją TLS | NOT MEASURED | Operator docelowy dołącza raport |
| Statyczna strona HTTPS WebAdmin | NOT MEASURED | Operator docelowy dołącza raport |
| Uwierzytelnione prywatne API read-only | NOT MEASURED | Operator docelowy dołącza raport |
| CPU, RSS, obciążenie MariaDB, błędy pod obciążeniem | NOT MEASURED | Operator docelowy dołącza obserwacje |
| Progi wydajności i dopuszczalna pojemność | NOT MEASURED | Decyzja operatora wymagana |

Nie deklaruje się SLO opóźnienia, przepustowości ani zasobów bez pomiaru, przeglądu i zatwierdzenia profilu przez właściciela hosta. Mikrobenchmark ani hosted CI nie zastępują rzeczywistych pomiarów operacyjnych.

Testy jednostkowe narzędzia i zielone GitHub CI **nie zastępują** tych rzeczywistych pomiarów. Dokument źródłowy: [EN/US](../us/BETA_0.4_STAGE_IV_PERFORMANCE.md). Decyzja wydania: [Etap IV](BETA_0.4_STAGE_IV.md).
