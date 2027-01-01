# CI w GitHub Actions

[Windows Server 2019, 2022 i 2025 x64 — instalacja i aktualizacja](WINDOWS.md)

Testy ncdc z konfliktem interfejsów rezerwują porty na obu adresach loopback i zachowują drugi nasłuch do gotowości klienta. Wyłącznie kolizja EADDRINUSE przy przydziale wybiera nową parę w ograniczonej pętli; sam test nie jest ponawiany. `integration.ncdc_ports` sprawdza deterministyczne kolizje TCP/UDP i sprzątanie.

Workflow `Check status` działa na runnerach GitHub-hosted `ubuntu-22.04`, `ubuntu-24.04` i `ubuntu-26.04`. Uruchamia się po pushu do `main` lub wskazanej gałęzi wydania, w tym `0.9.20-rc.2+build.96`, po otwarciu lub aktualizacji PR do `main` oraz ręcznie. Workflow ma uprawnienia tylko do odczytu i nie zachowuje poświadczeń po pobraniu kodu. [Definicja workflow](../../.github/workflows/build.yml)

Zadanie aplikacji kompiluje C++ Release, uruchamia pełny CTest wraz z testami systemd, buduje i testuje WebAdmin na Node.js 24 oraz uruchamia Chromium/Playwright na każdym obrazie Ubuntu. Osobno sprawdza zależności wykonawcze i uruchamia pełny audyt `npm audit --include=dev --include=prod --audit-level=high`. ASan i UBSan działają na wszystkich trzech obrazach i warunkują check `CI (C++ and WebAdmin)`. Osobne workflow obejmują CodeQL, TSAN i fuzzing, testy offline i loopback Etapu III oraz testy pamięci masowej i integracji Etapu IV. Publiczne testy Etapu III działają na Ubuntu 22.04 po ręcznym uruchomieniu przez właściciela. [Zależności](DEPENDENCIES.md) · [Linia beta](BETA.md)

Workflow bezpieczeństwa i testów end-to-end Etapu V obejmuje izolowane testy C++, WebAdminu, Chromium i publicznej bramy z MariaDB na wszystkich trzech obrazach Ubuntu. PR-y zmieniające kod, konfigurację lub testy sprawdzają commit gałęzi PR. Push do `main` sprawdza wynikowy commit tej gałęzi. Każdy wymagany test natywny musi znaleźć się w raporcie JUnit z wynikiem pozytywnym. Raporty zawierają SHA źródła, manifest SHA-256 i osobne wyniki instalacji usług, autoryzacji C++ z MariaDB, sprawdzania odcisków certyfikatów w ncdc, pomiaru obciążenia na loopback i SMTP. Po sprawdzeniu obrazu runnera i commitu plik `qualification.json` zawiera identyfikator uruchomienia GitHub Actions, numer próby i obraz Ubuntu. [Workflow Etapu V](../../.github/workflows/stage5-security-e2e.yml) · [Wymagane testy natywne](../../.github/stage5-ubuntu-native-tests.json)

Test instalatora Etapu IV kompiluje programy wymagane przez inwentarz instalacji, w tym `dc24h-service-controller`. Sprawdza instalację, ponowną instalację, odmowę i wycofanie na wszystkich trzech obrazach Ubuntu. [Workflow Etapu IV](../../.github/workflows/public-stage4-design.yml)

Jedna grupa współbieżności na workflow i ref ma `cancel-in-progress: false`. Zadanie aplikacji ma limit 120 minut, a sanitizery 90 minut. Każdy przebieg potwierdza zapisany w nim SHA źródła. [Bieżące wyniki GitHub Actions](https://github.com/adrianf87/dc24h.eu/actions)

## Windows Server 2022 i 2025 x64

Workflow `Windows Server` uruchamia się po pushu i dla PR do `main` lub gałęzi
wydania Build 92–96. Na obu obrazach testuje natywny hub, MariaDB, aktualizację
z Build 95 z wycofaniem oraz Local WebAdmin, Stage IV i Remote WebAdmin. Usługi
Windows używają Node.js 24 wybranego przez CI. [Workflow Windows](../../.github/workflows/windows.yml)

Ruleset `Main Branch Protection` wymaga obu kontroli GitHub Actions dla aktualnego commita PR.

- `Native hub and WebAdmin / windows-2022`
- `Native hub and WebAdmin / windows-2025`

GitHub wymaga udanego przebiegu danej kontroli w repozytorium z ostatnich siedmiu
dni. [Wymagane kontrole w GitHub](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks)

## Windows Server 2019 — kwalifikacja QEMU/KVM

Workflow `Windows Server 2019 qualification` instaluje gościa x64 z obrazu
ewaluacyjnego Microsoft ze stałą sumą SHA-256. Używa runnera GitHub-hosted Ubuntu
24.04 z KVM. Uruchamia się po pushu i dla PR do `main` lub gałęzi wydania Build
92–96, a także ręcznie. Gość sprawdza kompilację Windows 17763 i SHA źródła.
Uruchamia przenośne testy MSVC, kompilację WebAdminu, testy kontraktów i Chromium,
natywny CTest oraz kompilację bez bazy. Uruchamia również wspólne testy
instalatora Windows, ADC, ADCS, MariaDB, aktualizacji, wycofania, Local WebAdmin,
Stage IV i Remote WebAdmin. Test na kompilacji 17763 przygotowuje instalację
wyjściową z niezmienionego pakietu Build 95, sprawdza jego inwentarz i uruchamia
starego huba przez SCM. Instalator kandydata wykonuje plan aktualizacji,
wycofanie po nieudanym starcie i poprawną aktualizację.
[Workflow](../../.github/workflows/windows-2019-qualification.yml) · [Obraz ewaluacyjny Microsoft](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2019)

[Skrypt QEMU](../../.github/scripts/windows-vm.sh) zaczyna od profilu procesora
hosta. Jeśli przed uruchomieniem SSH przez 12 minut nie zmieni się czas zapisu
dysku, a dziennik przygotowania gościa jest pusty, skrypt ponawia instalację na
nowym dysku z funkcjami Hyper-V. Obie próby mają wspólny limit 55 minut.

Po instalacji gość uruchamia jedno zadanie kwalifikacji dla danego SHA, przebiegu
i numeru próby. Host sprawdza jego etap przez SSH i po przerwie wraca do nadzoru
nad tym samym zadaniem. Pętla odpytywania daje do 10 minut na odzyskanie SSH
w ramach 120-minutowego limitu kwalifikacji. Dopiero pomyślny wynik zadania
pozwala pobrać raporty i ZIP.

Na Windows Server 2019, 2022 i 2025 [wspólny walidator](../../.github/scripts/windows-ctest-report.ps1)
wymaga obu testów MSVC oraz siedmiu testów natywnych UCRT64. Sprawdza nazwy
i wyniki każdego testu, w tym `adc.login`. Brak, pominięcie lub powtórzenie
testu zatrzymuje kwalifikację. [Testy zainstalowanego pakietu](../../.github/scripts/windows-native.ps1)
sprawdzają też opcje CLI w wariantach z bazą i bez niej, konfigurację instalatora
przed rejestracją usług, wersję schematu oraz TLS 1.2 i 1.3 po nieudanej
i udanej wymianie certyfikatu ADCS.

W rulesecie `Main Branch Protection` użyj nazwy kontroli
`Windows Server 2019 QEMU/KVM — Full Qualification`. Kontrola sprawdza SHA źródła,
ID przebiegu, numer próby, tożsamość hosta i gościa oraz sumy kontrolne obu raportów
i wyników CTest. Raport gościa zawiera sposób przygotowania Build 95 i sumę
kontrolną jego inwentarza. Kontrola publikuje `qualification.json` i `SHA256SUMS` w artefakcie
`windows-2019-full-qualification-<run-id>-<attempt>`. Przetestowany ZIP jest dostępny
w `dc24h-windows-2019-x64-<attempt>`. Aby odtworzyć komplet wyników, ponów wszystkie zadania
workflow razem.
Po awarii plik `failure.log` w artefakcie `windows-2019-boot-diagnostics-<attempt>`
podaje etap awarii i kod zakończenia. Etapy WebAdminu rozróżniają instalację
Node.js, zależności npm, kompilację, testy kontraktów oraz przygotowanie
i uruchomienie Chromium. Host QEMU pobiera instalator Node.js i sprawdza jego
sumę SHA-256 przed uruchomieniem gościa. Gość ponownie sprawdza tę sumę
przed instalacją.

## Debian 11, 12 i 13 — kwalifikacja QEMU/KVM

[Stage V](../../.github/workflows/debian-vm-stage5.yml) uruchamia etapy I–IV dla trzech dystrybucji w 24 zadaniach gościa. Automat działa dla PR do `main` oraz po pushu do `main` lub wskazanej gałęzi wydania. Testy obejmują granice bezpieczeństwa, piny ncdc oraz po trzy okna ADC i ADCS z 32 żądaniami na profil. Wszystkie VM wykorzystują KVM i dostępne vCPU (`nproc`).

Każda kontrola `Full Qualification` wymaga sukcesu etapów I–IV dla całej macierzy oraz ośmiu raportów dla swojej dystrybucji z identycznym SHA, ID przebiegu i numerem próby. Po błędzie należy ponowić cały workflow. Raport JSON ma manifest SHA-256. CI pobiera konkretną kompilację obrazu dla każdej dystrybucji i porównuje jej sumę SHA-512 z oficjalnym manifestem oraz plikiem `.github/debian-cloud-images.json`. Aktualizacja obrazu wymaga zmiany identyfikatora kompilacji i sumy kontrolnej w tym pliku.

Początkowe limity izolowanego endurance: ADC p99 ≤ 200 ms, ADCS ≤ 500 ms, minimum 3,2 udanych żądań/s i wzrost RSS ≤ 32 MiB. To pomiar referencyjny Debiana, nie deklaracja wydajności produkcyjnej. Dodaj checks do Rulesetu po zaliczeniu Stage V i scaleniu workflow. Kwalifikacja CI nie zatwierdza wydania ani wdrożenia na VPS.

## Debian 11 Bullseye

[Workflow etapów I–V](../../.github/workflows/debian-vm-stage5.yml)
sprawdzają Debiana 11 amd64 na runnerze Ubuntu 24.04 z KVM.
Pilot buduje programy z inwentarza wydania i zapisuje wersje narzędzi gościa,
SHA źródła i sumę obrazu. Stage II uruchamia CTest, ASan, UBSan, TSAN i
ograniczone przebiegi fuzzingu. Gość buduje ncdc z przypiętego wydania źródłowego.
[Manifest obrazu Debiana](https://cloud.debian.org/images/cloud/bullseye/20260821-2577/SHA512SUMS)

Wersja Playwright z lockfile pobiera dla Bullseye Chromium Headless Shell
przeznaczony dla Debiana 12. Przeglądarka, test startu i test WebAuthn
działają w gościu Debian 11 na jego bibliotekach. Ręczny Stage V domyślnie
obejmuje wszystkie trzy dystrybucje. Ustaw `include_bullseye=false`, aby
w ręcznym przebiegu sprawdzić Debiana 12 i 13. Po zielonym przebiegu PR
i scaleniu workflow można dodać `Debian 11 QEMU/KVM — Full Qualification`
do istniejącego Rulesetu.
[Wymagania Playwright](https://playwright.dev/docs/intro#system-requirements)
