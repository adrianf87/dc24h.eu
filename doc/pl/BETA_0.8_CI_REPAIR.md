# Beta-0.8.x — sprawdzenie etapów i poprawka CI

Zadanie [#240](https://github.com/adrianf87/dc24h.eu-high-starter/issues/240), wspólna gałąź `beta-0.8.x-stage-full`, roboczy [PR #241](https://github.com/adrianf87/dc24h.eu-high-starter/pull/241), baza chronionego main `20eae07`.

**Wszystkie 10 jednostek pracy jest w historii gałęzi:** Etapy I–V (`beta-0.8.1`–`beta-0.8.20`) oraz Fix Passy 1–5. Jest to zakończenie kodowania zaplanowanych etapów, **nie potwierdzenie odbioru**: wymagany jest komplet zielonych testów dla dokładnego, ostatecznego SHA i późniejsza osobna decyzja Ownera. Nie zamykamy teraz zadania i nie scalamy PR do `main`.

## Inwentarz implementacji

Dziesięć zatwierdzonych przez Ownera jednostek ma odrębne commity:

| Jednostka | Historyczny commit |
| --- | --- |
| Etap I | `884d9ab`–`fb4edc1` |
| Etap II | `7ae4b9f` |
| Etap III | `e00016a` |
| Etap IV | `e131674` |
| Etap V | `5767c5f` |
| Fix Pass 1 | `5d5465e` |
| Fix Pass 2 | `33efe78` |
| Fix Pass 3 | `d1c854c` |
| Fix Pass 4 | `8906944` |
| Fix Pass 5 | `c3c939d` |

Sama obecność commitów nie jest odbiorem końcowej matrycy ani zgodą Ownera.

## Zdiagnozowany błąd

W [GitHub Actions 45471721340](https://github.com/adrianf87/dc24h.eu-high-starter/actions/runs/45471721340) dla `c3c939d` Ubuntu 22.04 i 24.04 przeszły walidację VM, ale Ubuntu 26.04 zakończył się w kroku `Measure authenticated real C++ to Node to Apache HTTPS` rzeczywistym błędem Chromium `client_error:restored_options_429`. Testy bazodanowe, CTest, WebAdmin browser i integracja API C++ i pomiar 24/24 HTTPS zakończyły się przed tym punktem powodzeniem. Pozostałe workflow C++/WebAdmin, CodeQL i TSAN/fuzz były zielone dla tego SHA.

Odizolowany test odtwarzania wykonuje opcjonalną próbę powtórzenia zużytego kodu TOTP (prawidłowo odrzuconą), ponowne logowanie hasłem i TOTP oraz niezależne logowanie hasłem i passkey. Gateway celowo zachowuje w checkpoint MariaDB/pięciu magazynów prywatny limit **czterech prób logowania na konto w ciągu 60 sekund**. Na szybszym obrazie Ubuntu piąta prawidłowa próba trafiała w HTTP 429, zanim test mógł ocenić odtworzony klucz WebAuthn. Zachowanie limitera było prawidłowe; błąd dotyczył harmonogramu fixture.

Poprawiono wyłącznie test CI: odczytuje on wyłącznie lokalny jednorazowy odtworzony katalog limitera, wyprowadza istniejące klucze HMAC bucketów z pierwotnego syntetycznego tokenu usługi i dopuszcza świeże, osobno autoryzowane logowanie Chromium passkey dopiero po wygaśnięciu istniejącego budżetu; czeka tylko wtedy, gdy pierwotne 60-sekundowe okno jeszcze blokuje nową próbę. Zachowany jest jednosekundowy budżet autorytetu hasła C++. Kontroluje również globalny limit, brakujące wpisy i błędne znaczniki czasu; w takich przypadkach przerywa test. **Nie resetuje katalogu, nie zwiększa limitów i nie obchodzi haseł, MFA ani audytu**. Format prywatnych danych i semantyka restore pozostają bez zmian. Dodano 5 pozytywnych/negatywnych unit cases pomocnika harmonogramu do workflow VM przed pełnym rzeczywistym Chromium fixture.

Testy lokalne: 5/5 pomocniczych, składnia Python, dokumentacja i metadane `beta-0.8.20` — OK. Lokalne środowisko nie ma pełnego toolchain i nie jest dowodem odbioru. Rzeczywisty test C++/Node/Apache/MariaDB v11/pięciu magazynów/Chromium musi zostać wykonany przez kolejny workflow na GitHub-hosted Ubuntu 22.04/24.04/26.04.

**Po push/uruchomieniu CI zakończyć pracę bez oczekiwania na wyniki.** Zostawić PR jako Draft i zadanie otwarte, dopóki późniejsza kontrola dokładnego SHA oraz decyzja Ownera nie pozwolą na dalsze działania. Bez wdrożenia, tagowania, wydania, publikacji, aktywacji listenera produkcyjnego i scalania do `main`. Nie deklaruje się produkcyjnego SLA, fizycznego urządzenia WebAuthn, niezależnej certyfikacji DC++/AirDC++ ani gwarancji odtworzenia na docelowym hoście.

[Oryginał EN/US](../us/BETA_0.8_CI_REPAIR.md).
