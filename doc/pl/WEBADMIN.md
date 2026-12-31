# WebAdmin — 0.9.20-rc.2+build.96

[Windows Server 2019, 2022 i 2025 x64 — instalacja i aktualizacja](WINDOWS.md)

Przełącznik języka otwiera odpowiednią instrukcję z rewizji Git, z której
zbudowano interfejs. [Historia WebAdmina](WEBADMIN_HISTORY.md) opisuje zakres
wcześniejszych etapów.

## Wybór interfejsu

- Uruchom [lokalny adapter Vite](API.md) na zaufanej stacji roboczej z tym samym
  efektywnym UID co hub. Adapter deweloperski domyślnie służy do odczytu metryk.
  Gniazdo i token API przechowuj prywatnie, poza źródłami WebAdmina i katalogiem
  serwowanym przez WWW. [Zabezpieczenia API](API_SECURITY.md) opisują
  uwierzytelnione operacje utrzymaniowe.
- Do demonstracji na loopbackie użyj [podglądu Apache HTTPS](APACHE2_HTTPS.md).
  Osobny lokalny adapter API opisuje [instrukcja proxy HTTPS](APACHE2_PROXY.md).
- [Zdalna brama tylko do odczytu](REMOTE_GATEWAY.md) udostępnia własny
  uwierzytelniony interfejs. [Instrukcja Stage IV](STAGE_IV_DEDICATED_SERVICE.md)
  opisuje publiczny interfejs z kodem e-mail i sesjami w MariaDB. Przed
  udostępnieniem produkcyjnym obowiązują [warunki odbioru bezpieczeństwa](STAGE-V-SECURITY-E2E-ACCEPTANCE.md).

## Budowanie i instalacja podglądu

Uruchom polecenia w czystym checkoutcie z Node.js 24, tak jak w CI.

```sh
npm --prefix webadmin ci
npm --prefix webadmin run build
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release -DDC24H_INSTALL_WEBADMIN=ON
cmake --install build-release --component WebAdmin --prefix "$preview_prefix"
```

Ustaw wcześniej `preview_prefix` na docelową ścieżkę instalacji. Wskaż katalog
`share/dc24h/webadmin` w [przykładzie Apache](../../config/apache2-webadmin.conf.example)
lub jego [wariancie HTTPS](APACHE2_HTTPS.md). Przed zastosowaniem konfiguracji
uruchom `apache2ctl configtest`. Aktualizację dopasowanej instalacji huba,
WebAdmina i baz opisuje [instrukcja aktualizacji offline](SERVER_UPGRADE.md).

Opcjonalny komponent CMake sprawdza rewizję Git, wersje i sumy SHA-256 plików
podczas konfiguracji i instalacji. Przed atomową podmianą synchronizuje pliki
oraz katalogi, a po niej synchronizuje oba katalogi nadrzędne. Podgląd serwuje
też zweryfikowane pliki JavaScript i CSS z maksymalnie dwóch poprzednich
wydań. Gdy ta sama nazwa wskazuje różne dane, instalator przerywa operację
przed publikacją. Do odtworzenia zachowuje najnowszą kopię każdego z maksymalnie
dwóch różnych wcześniejszych wydań, z pominięciem wydania aktywnego. Zachowuje
też najnowszą kopię starszego lub lokalnie zmienionego katalogu. Kopie leżą
poza katalogiem serwowanym przez Apache.

## Weryfikacja opublikowanego archiwum

Pobierz archiwum z udanego [workflow pochodzenia WebAdmina](https://github.com/adrianf87/dc24h.eu/actions/workflows/webadmin-provenance.yml)
dla instalowanej rewizji `main`. Ustaw `run_id` na identyfikator uruchomienia Actions.
Użyj poniższych poleceń w czystym checkoutcie tej rewizji z pustym `webadmin/dist`.

```sh
sha=$(git rev-parse HEAD)
gh run download "$run_id" --repo adrianf87/dc24h.eu --name "dc24h-webadmin-$sha"
for predicate in https://slsa.dev/provenance/v1 https://cyclonedx.org/bom; do
  gh attestation verify dc24h-webadmin.tar.gz --repo adrianf87/dc24h.eu \
    --signer-workflow adrianf87/dc24h.eu/.github/workflows/webadmin-provenance.yml \
    --source-ref refs/heads/main --source-digest "$sha" --deny-self-hosted-runners \
    --predicate-type "$predicate" || exit 1
done
tar -xzf dc24h-webadmin.tar.gz -C webadmin -- dist
```

Archiwum zawiera statyczny build i spis zależności CycloneDX na podstawie
lockfile'a. Atestacje Sigstore wiążą oba z sumą archiwum i podpisującym
workflow. Po weryfikacji i rozpakowaniu zacznij od kroku konfiguracji CMake
powyżej. [Weryfikacja atestacji w GitHub CLI](https://cli.github.com/manual/gh_attestation_verify)

## Testy

Zbuduj cel `webadmin_live_process_tests` w katalogu kompilacji testów CMake i uruchom
`npm --prefix webadmin run test:integration -- ../build/dc24h` z katalogu repozytorium.
Test uruchamia izolowany hub i sprawdza WebAdmin w Chromium przez Playwright.

`npm --prefix webadmin test` uruchamia testy TypeScript. Po zbudowaniu UI
z czystego checkoutu i zainstalowaniu Chromium przez Playwright uruchom
`npm --prefix webadmin run test:static-preview`. Test uruchamia tymczasowe
podglądy Apache HTTP i HTTPS oraz sprawdza żądania przeglądarki podczas
aktualizacji. [Wymagania integracji](TESTING.md)
