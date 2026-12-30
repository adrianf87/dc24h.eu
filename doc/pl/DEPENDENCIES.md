# Zależności — alpha-0.9.17

Kontrola bibliotek i automatyczne testy bezpieczeństwa. Gałąź powstaje z main `6940992`. Nazwa gałęzi to `alpha-0.9.17`.

Konfiguracja wymaga OpenSSL 3 i libcurl w wersji co najmniej 7.68. Trzy programy natywne łączą bezpośrednio OpenSSL, libgcrypt, MariaDB i jeden SONAME utf8proc. Program `dc24h` łączy też libcurl do rejestracji w katalogach hubów. Audyt sprawdza dokładne wersje npm, integralność lockfile i nazwy wymaganych testów bezpieczeństwa.

## Aktualizacja polityki zależności — Build 43

Bieżąca konfiguracja CMake wymaga MaxMindDB do natywnego odczytu lokalizacji sieciowej. Wspólne biblioteki konfiguracji i sieci dołączają ją do wszystkich trzech audytowanych programów. Do kompilacji wymagany jest `libmaxminddb-dev`, a wymagany SONAME w czasie działania to `libmaxminddb.so.0` (pakiet `libmaxminddb0`). Audyt odrzuca brak biblioteki, inny lub dodatkowy SONAME MaxMindDB, niepowiązane biblioteki i niewybrane środowiska sanitizerów. Jest to ścisłe uzupełnienie polityki zależności, nie obejście; dotychczasowe kontrole rzeczywistych ELF, npm i testów bezpieczeństwa pozostają obowiązkowe. Historyczny punkt odniesienia alpha i wzmianki o schemacie poniżej opisują wcześniejsze prace, nie bieżący schemat wydania.

## Pliki wykonywalne huba

`dependencies.audit` czyta sekcję dynamiczną `dc24h`, `dc24h-owner` i `dc24h-account-admin`. Każdy z nich musi potrzebować wszystkich tych bibliotek:

- `libssl.so.3`
- `libcrypto.so.3`
- `libgcrypt.so.20`
- `libmaxminddb.so.0` (Build 43)

Buildy z `DC24H_ENABLE_DATABASE=ON` wymagają także `libmariadb.so.3`. W wariancie bez MariaDB obecność tej biblioteki kończy audyt błędem.

Każdy plik musi też potrzebować dokładnie jednej biblioteki utf8proc: `libutf8proc.so.2` albo `libutf8proc.so.3`. Ubuntu 22.04 dostarcza `libutf8proc.so.2`. Debian 12, Debian 13, Ubuntu 24.04 i Ubuntu 26.04 dostarczają `libutf8proc.so.3`.

Środowisko C++ może dodatkowo potrzebować `libc.so.6`, `libstdc++.so.6`, `libgcc_s.so.1` i `libm.so.6`. Każda inna biblioteka dzielona kończy test niepowodzeniem. Pliki nie mogą mieć `RPATH` ani `RUNPATH`.

Build AddressSanitizer może dodatkowo potrzebować `libasan.so.8`. Build UndefinedBehaviorSanitizer może dodatkowo potrzebować `libubsan.so.1`. Build ThreadSanitizer może dodatkowo potrzebować `libtsan.so.2`. Zwykły build kończy się niepowodzeniem, gdy obecne jest jedno z tych środowisk. Wybrane środowisko sanitizera musi być obecne w tym buildzie. Zwykłe buildy Debug i Release zostawiają `DC24H_SANITIZER` puste.

## WebAdmin

Zależności i zależności deweloperskie w `package.json` są dokładnymi wersjami `major.minor.patch`. Muszą zgadzać się z pakietem głównym w `package-lock.json`. Każdy zablokowany pakiet, który ma adres pobrania, musi używać `https://registry.npmjs.org/` i integralności `sha512`. Audyt nie instaluje pakietów i nie pyta rejestru, czy istnieje nowsza wersja.

## Testy bezpieczeństwa

`tests/security_tests.manifest` wymienia testy bezpieczeństwa, które CMake rejestruje zawsze. `dependencies.audit` kończy się niepowodzeniem, gdy jednej z tych nazw nie ma w buildzie. CMake 3 zapisuje każdą nazwę CTest jako argument nawiasowy. CMake 4.4 cytuje nazwę, która nie zawiera cudzysłowu, znaku dolara ani ukośnika wstecznego. Audyt przyjmuje obie formy. `systemd.sandbox` pozostaje warunkowy od narzędzi systemd, tak jak dotychczas. Manifest nie oznacza, że te testy pokrywają każde zagrożenie.

## Granice

Check status w GitHub buduje Debug i Release na publicznych runnerach `ubuntu-22.04`, `ubuntu-24.04` i `ubuntu-26.04`. Audyt działa wewnątrz tego istniejącego kroku testów. Nie dodaje zadania, macierzy sanitizerów ani skanu sieci. Schemat v9 pozostaje bez zmian. `configuration.manage` i `hub.manage` pozostają niezaimplementowane. Kick i mute w przeglądarce pozostają bez wysyłki. Status i health zostają tylko z bearer. `Require local` zostaje. Żadne zagrożenie szczątkowe nie jest zamknięte.
