# CI w GitHub Actions

Testy ncdc z konfliktem interfejsów rezerwują porty na obu adresach loopback i zachowują drugi nasłuch do gotowości klienta. Wyłącznie kolizja EADDRINUSE przy przydziale wybiera nową parę w ograniczonej pętli; sam test nie jest ponawiany. `integration.ncdc_ports` sprawdza deterministyczne kolizje TCP/UDP i sprzątanie.

Workflow `Check status` działa na runnerach GitHub-hosted `ubuntu-22.04`, `ubuntu-24.04` i `ubuntu-26.04`. Wywołują go push do `main` lub `feature/stage4-webadmin-dedicated-service`, PR do `main` oraz uruchomienie ręczne. Workflow ma uprawnienia tylko do odczytu i nie zachowuje poświadczeń po pobraniu kodu. [Definicja workflow](../../.github/workflows/build.yml)

Zadanie aplikacji kompiluje C++ Release, uruchamia pełny CTest wraz z testami systemd, buduje i testuje WebAdmin na Node.js 24 oraz uruchamia Chromium/Playwright i audyt npm na każdym obrazie Ubuntu. ASan i UBSan działają na wszystkich trzech obrazach i warunkują check `CI (C++ and WebAdmin)`. Osobne workflow obejmują CodeQL, TSAN i fuzzing, testy offline i loopback Etapu III oraz testy pamięci masowej i integracji Etapu IV. Publiczne testy Etapu III działają na Ubuntu 22.04 po ręcznym uruchomieniu przez właściciela. [Zależności](DEPENDENCIES.md) · [Linia beta](BETA.md)

Workflow bezpieczeństwa i testów end-to-end Etapu V obejmuje izolowane testy C++, WebAdminu, Chromium i publicznej bramy z MariaDB na wszystkich trzech obrazach Ubuntu. PR-y zmieniające kod, konfigurację lub testy sprawdzają commit gałęzi PR. Push do `main` sprawdza wynikowy commit tej gałęzi. Raporty zawierają SHA źródła oraz manifest SHA-256. [Workflow Etapu V](../../.github/workflows/stage5-security-e2e.yml)

Jedna grupa współbieżności na workflow i ref. Pull request anuluje trwający przebieg tego samego workflow po nadejściu nowszego commita, żeby najnowszy HEAD mógł wystartować bez czekania na zastąpione macierze. Push do `main` zostawia `cancel-in-progress` wyłączone i nadal kwalifikuje każdy zapisany SHA źródła. Zadanie aplikacji ma limit 120 minut, a sanitizery 90 minut. Anulowany przebieg pull requesta nie jest dowodem exact-head. [Bieżące wyniki GitHub Actions](https://github.com/adrianf87/dc24h.eu/actions)

## Debian 12 i 13 — kwalifikacja QEMU/KVM

[Stage V](../../.github/workflows/debian-vm-stage5.yml) wywołuje etapy I–IV w jednym przebiegu (16 maszyn testowych), dodając testy granic bezpieczeństwa, pinów ncdc i trzy okna ADC oraz ADCS po 32 żądania na profil. Wszystkie VM wykorzystują KVM i dostępne vCPU (nproc). Wcześniejsze workflow Debian pozostają uruchamialne ręcznie; Ubuntu pozostaje niezależne.

Bramki `Debian 12 QEMU/KVM — Full Qualification` i `Debian 13 QEMU/KVM — Full Qualification` wymagają sukcesu wszystkich etapów, ośmiu raportów na dystrybucję z identycznego SHA, ID przebiegu i numeru próby. Po błędzie należy ponowić cały workflow. Raport JSON ma manifest SHA-256. CI pobiera konkretną kompilację obrazu dla każdej dystrybucji i porównuje jej sumę SHA-512 z oficjalnym manifestem oraz plikiem `.github/debian-cloud-images.json`. Aktualizacja obrazu wymaga zmiany identyfikatora kompilacji i sumy kontrolnej w tym pliku.

Początkowe limity izolowanego endurance: ADC p99 ≤ 200 ms, ADCS ≤ 500 ms, minimum 3,2 udanych żądań/s i wzrost RSS ≤ 32 MiB. To pomiar referencyjny Debiana, nie deklaracja wydajności produkcyjnej. Dodaj checks do Rulesetu po zaliczeniu Stage V i scaleniu workflow. Kwalifikacja CI nie zatwierdza wydania ani wdrożenia na VPS.
