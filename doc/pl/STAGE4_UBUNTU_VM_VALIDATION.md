# Etap IV: izolowane testy na maszynach Ubuntu

Gałąź `test/stage4-ubuntu-vm-validation` jest utworzona na podstawie `main` po
scaleniu etapu IV (beta-0.4.13–0.4.16). Służy wyłącznie do weryfikacji; nie
wdraża usług, nie udostępnia WebAdmin publicznie i nie zatwierdza wydania.

## Maszyny GitHub Actions

Workflow [Stage IV isolated Ubuntu VM validation](../../.github/workflows/stage4-ubuntu-vm-validation.yml)
uruchamia jednakowy zestaw na świeżych maszynach GitHub-hosted Ubuntu **22.04**, **24.04** i
**26.04**. Każda maszyna:

1. Instaluje przypięte w zakresie testów zależności C++20, MariaDB server/client, OpenSSL i Apache2 za pomocą instalatora
   z limitami czasu dla repozytoriów apt.
2. Kompiluje rzeczywisty serwer C++ i wszystkie fixture CTest w konfiguracji Release; konfiguracja ma zakończyć się błędem przy brakujących zależnościach integracyjnych.
3. Wykonuje procesowe testy kopii bazy, odtwarzania, migracji i odporności na awarie/restart na **tymczasowej
   MariaDB**, dostępnej tylko przez prywatny Unix socket.
4. Sprawdza **jednorazowy Apache2 loopback HTTPS gateway**, TLS oraz negatywne przypadki proxy/dostępu, a także regresje API i ADCS TLS.
5. Uruchamia rzeczywisty serwer ADC/ADCS jedynie pod `127.0.0.1`, z losowymi
   portami i jednorazowym samopodpisanym certyfikatem localhost; wykonuje 12 ograniczonych
   prób na protokół z weryfikacją certyfikatu ADCS.
6. Instaluje pakiety WebAdmin z lockfile, buduje WebAdmin (React, TypeScript, Vite), instaluje Chromium oraz uruchamia
   testy przeglądarkowe E2E, jednostkowe i integrację z rzeczywistym API C++.

Wyłącznie niepoufne agregaty opóźnień i udanych prób oraz raport CTest JUnit są przechowywane jako
artefakt `stage4-ubuntu-vm-<runner>` przez 7 dni.

## Wyniki i ograniczenia

Wypchnięcie gałęzi lub otwarcie PR do `main` uruchamia macierz testów. Każda
maszyna ma limit 90 minut; instalator apt ma osobne limity czasu. **Wszystkie
trzy zadania muszą zakończyć się sukcesem**. Test czerwony, brakujący, anulowany, wiszący lub po przekroczeniu czasu nie jest zaliczony. Przejrzyj logi joba i uruchom ponownie dopiero po usunięciu przyczyny. Workflow sam niczego nie scala ani nie wdraża.

### Reprodukcja lokalna

Na odizolowanym hoście z zainstalowanymi wymaganymi usługami testowymi:

```bash
cmake -S . -B build/Stage4VM -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DDC24H_REQUIRE_INTEGRATION_TESTS=ON
cmake --build build/Stage4VM --parallel 2
ctest --test-dir build/Stage4VM --output-on-failure -R '^beta\.04\.stage4\.vm\.probe$'
```

Pomiar ADC/ADCS (12 połączeń przy 4/s) jest testem kontrolnym, **nie** benchmarkiem przepustowości ani pojemności i nie stanowi pomiaru docelowego procesora Intel Xeon D-1521 i 31 997 MiB RAM.

### Granice dowodów i pozostałe bramki

- Wyniki VM Ubuntu **nie są** pomiarami na docelowym Debianie 13 Trixie i nie dowodzą zgodności wdrożeniowej Debian 12/13.
- Jednorazowe testy backup/recovery MariaDB nie są odtworzeniem kopii o rozmiarze produkcyjnym, pomiarem docelowych RPO/RTO ani akceptacją disaster recovery.
- Workflow automatyczny nie zastępuje niezależnego audytu bezpieczeństwa, przeglądu operatora, decyzji o publicznym dostępie ani ręcznej autoryzacji wydania.
- Wszystkie takie otwarte wymagania muszą pozostać w [Issue #223](https://github.com/adrianf87/dc24h.eu-high-starter/issues/223) do dołączenia rzeczywistych dowodów.

Nie używać publicznego huba, wspólnej bazy ani prawdziwych danych administratora
do tych testów.
