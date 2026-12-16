# Beta 0.7.x — Fix Pass 3: kopie offline i rollback pakietu (0.7.9–0.7.12)

**Status:** przeprowadzono przegląd Etapu III i lokalne testy regresyjne. Pełne CI na nowym SHA wymaga osobnej weryfikacji. **Brak akceptacji; NO-GO dla merge, wydania i wdrożenia.** Wyłącznie Fix Pass 3, wspólna gałąź `beta-0.7.x-stage-full`, szkic PR #239, Issue #238.

## Potwierdzone błędy i naprawy

1. Funkcja `stage4_private_recovery_drill.private_directory()` dotąd wykonywało `lstat` tylko na katalogu końcowym. Ścieżka mogła zawierać dowiązanie symboliczne w katalogu nadrzędnym i nadal przejść kontrolę. Teraz każdy składnik ścieżki jest sprawdzany przez `lstat`; symlink lub element niebędący katalogiem powoduje odmowę **bez utworzenia celu odtwarzania**.
2. W funkcji `read_private()` kontrolowany był tylko jego rozmiar po operacji. Równoczesna podmiana zawartości o tej samej długości lub ścieżki do nowego pliku mogła pozostać niewykryta na poziomie pojedynczego odczytu. Dodano porównanie rozmiaru oraz czasów modyfikacji/zmiany oryginalnego deskryptora pliku, a po odczycie także pary urządzenie/inode ścieżki. Nadal obowiązują sumy manifestu i całej pary SQL + pięć plików. **Zatrzymanie wszystkich zapisów jest konieczne**; testy plików nie zapewniają atomowości działającej usługi.

Nowe przypadki negatywne odrzucają symlink w ścieżce źródła, symlink w katalogu nadrzędnym nowego celu oraz modyfikację pliku o tym samym rozmiarze podczas odczytu. Wszystkie odmawiają bez tworzenia katalogu docelowego.

## Wyniki przeglądu czterech patchy

| Patch | Sprawdzono | Wynik / ograniczenie |
| --- | --- | --- |
| **0.7.9** | Manifest pary SQL v11 + pięć plików, sumy i uprawnienia, zmiany w trakcie kopiowania | **Naprawiono symlinki w ścieżce i odczyt modyfikowanego pliku.** Sam hash nie dowodzi, że procesy zapisu były zatrzymane |
| **0.7.10** | Read-only preflight, puste cele, brak/niespójność plików, wersja migracji, odmowy bez ujawniania treści | **Dodano odmowę celu z pośrednim symlinkiem.** Po imporcie na świeżą MariaDB wymagana jest kontrola `--database-status` z C++ |
| **0.7.11** | Testowy `dc24h-high-starter-ci-fixture`, pochodzenie binarki, nieaktywna jednostka systemd, odmowa nadpisania | Nie potwierdzono kolejnego błędu lokalnie; pakiet nie służy do wdrożenia |
| **0.7.12** | Poprzednia/bieżąca binarka, uszkodzony `.deb`, błąd `preinst`, stan `dpkg`, ponowna instalacja starszej wersji i świeże odtworzenie | Wymaga uruchomienia na jednorazowym Ubuntu CI; nie obejmuje żywej usługi ani wszystkich awarii `postinst` |

### Szczegółowy rejestr sprawdzonych źródeł

| Patch | Pliki i przypadki | Granica dowodu |
| --- | --- | --- |
| 0.7.9 | `stage1_recovery_bundle.py`, `stage4_private_recovery_drill.py`, `stage1_recovery_bundle_tests.cpp`: sześć hashy źródłowych, zgodny manifest, uprawnienia owner-only, niepełne i zmienione kopie | Bezczynność writerów jest deklaracją operatora, nie dowodem kryptograficznym |
| 0.7.10 | `beta07_recovery_preflight`, `beta07_recovery_preflight_tests.cpp`: izolacja celu, błędny SHA, brakujące/częściowe pliki, pliki z różnych generacji, kształt rekordów migracji i redagowane błędy | Read-only preflight; dopiero rzeczywisty import i C++ database-status na świeżej MariaDB potwierdzają semantykę schematu |
| 0.7.11 | `beta_evidence deb-fixture`, `beta07_ci_deb_tests.cpp`: stała testowa nazwa/wersja, dokładne pochodzenie binarium, nieaktywna jednostka systemd, brak standardowych maintainer scripts, odmowa nadpisania archiwum | Nie jest produkcyjnym pakietem |
| 0.7.12 | `beta07_dpkg_process_tests.cpp`: hashe i wersje poprzedniego/bieżącego binarium, rzeczywista odmowa dpkg preinst, uszkodzone archiwum, stan pakietu po awarii, ponowna instalacja poprzedniej wersji i zgodny restore v11/pięciu plików po restarcie MariaDB | Wymaga hosted Ubuntu VM; nie jest symulacją dowolnej awarii post-install ani żywej usługi |

## Kontrola końcowa

Lokalne testy: `stage4_private_recovery_tests.cpp`, przeniesiona do C++20 grupa CTest `beta.07.recovery.preflight`, `stage1_recovery_bundle_tests.cpp`, `beta07_ci_deb_tests.cpp`, a także `git diff --check`. Pełne CI musi objąć ten sam końcowy SHA na **GitHub-hosted Ubuntu 22.04/24.04/26.04**: C++, WebAdmin/Chromium, CodeQL, ASan/UBSan, systemd, ADC/ADCS/TLS, MariaDB/odtwarzanie, `dpkg` i benchmarki. Wynik `pending`, niepełny, niezaliczony lub pominięty wymagany job **blokuje akceptację**, nie zakończenie pracy po uruchomieniu CI.

Dokładne liczby testów i źródłowy SHA należą do końcowego przekazania PR/Issue. Wcześniejszy zielony commit nie dowodzi zaliczenia poprawki. Nie wykonuj pomiarów Debian/Xeon ani zadań poza wyznaczoną pulą hosted Ubuntu. Nie udostępniaj SQL, prywatnych plików ani pakietu CI, nie stosuj na produkcji, nie zmieniaj `main` ani statusu PR na gotowy do merge. Po push **kończymy bez oczekiwania na CI**. Fix Pass 4 wymaga osobnego polecenia OWNER.

[Oryginał EN/US](../us/BETA_0.7_FIX_PASS_3.md).
