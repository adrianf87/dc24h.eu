# Windows Server 2022 i 2025 x64

Build 92 wprowadza eksperymentalny profil Windows. Hub współdzieli z Linuksem kod C++20 odpowiedzialny za logowanie ADC, Tiger/192, konta, czat, wyszukiwanie, transfery, bany, limity, migracje SQL i zasady TLS. W Windows połączenia obsługują Winsock i IOCP. OpenSSL wymienia dane przez bufory BIO, dzięki czemu zachowujemy pełną szerokość 64-bitowego uchwytu gniazda. Linux nadal używa epoll.

Profil Windows obsługuje konsolę, usługi SCM, lokalny odczyt stanu huba w WebAdminie, administrację kontami Stage IV, kopię zapasową z próbą odtworzenia offline oraz wdrażanie odnowionych certyfikatów ADCS. Panel Stage IV dodaje logowanie z kodem e-mail, zarządzanie kontami i banami oraz historię audytu. Brama Remote WebAdmin z TOTP i WebAuthn pozostaje dostępna na Linuksie. Dopuszczenie produkcyjne wymaga kwalifikacji na obu obrazach Windows Server. [Konfiguracja usług Stage IV](STAGE_IV_DEDICATED_SERVICE.md)

## Kompilacja jednej rewizji

Użyj Node.js 24 oraz PowerShella od wersji 7.4. W głównym katalogu repozytorium zbuduj panel React i TypeScript oraz lokalny adapter.

```powershell
npm --prefix webadmin ci --no-audit --no-fund
npm --prefix webadmin run build
npm --prefix webadmin run build:windows
npm --prefix webadmin run build:windows-stage4
npm --prefix webadmin run build:stage4:ui
```

W aktualnej powłoce MSYS2 UCRT64 wykonaj poniższe polecenia. Każdy kompilator powinien mieć osobny katalog kompilacji. [Workflow Windows](../../.github/workflows/windows.yml) sprawdza dodatkowo dwa przenośne testy C++20 z `cmake/portable` przy użyciu MSVC.

```sh
pacman -S --needed mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,libgcrypt,libutf8proc,openssl,libmariadbclient,nlohmann-json,curl,libmaxminddb,libarchive,zlib}
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-win --parallel 4
ctest --test-dir build-win --output-on-failure --no-tests=error
./build-win/dc24h.exe --version
./build-win/dc24h.exe
```

Konsola domyślnie nasłuchuje ADC na `127.0.0.1:1511`. Zatrzymaj ją przez Ctrl+C. Osobny wariant z `-DDC24H_ENABLE_DATABASE=OFF` odrzuca konfigurację bazy. W PowerShellu przygotuj pakiet tej samej rewizji. W razie potrzeby dostosuj katalog MSYS2.

```powershell
./packaging/windows/package.ps1 -Build build-win -Runtime C:\msys64\ucrt64\bin -Destination build-package
./build-package/install.ps1 -VerifyOnly
```

## Logi i GeoLite2

Ustaw opcje `[logging]` w pliku INI konsoli lub w pliku wskazanym przez `protocol_file` usługi. Utwórz osobny katalog logów na lokalnym NTFS z dostępem dla konta SYSTEM, Administratorów i konta uruchamiającego hub. W przypadku usługi nadaj `NT SERVICE\dc24h` prawo Modyfikacja w tym katalogu i jego plikach. Ścieżki względne liczą się od katalogu pliku INI.

```ini
[logging]
level = info
file = logs/dc24h.log
connection_json_file = logs/connections.jsonl
connections = on
chat = on
```

Każdy log obraca się po osiągnięciu 16 MiB i zachowuje jedną poprzednią kopię z rozszerzeniem `.1`. Zastosuj te same zasady przechowywania i dostępu do plików po rotacji, ponieważ mogą zawierać metadane połączeń.

Uruchamiaj narzędzie GeoLite2 z PowerShella z uprawnieniami administratora. Instaluj trzy archiwa razem. Hub zarządzany jako usługa wczytuje wersjonowane zestawy z `%ProgramData%\dc24h\maxminddb` i wykrywa nowe generacje podczas pracy.

```powershell
& "$env:ProgramFiles\dc24h\bin\dc24h-maxmind.exe" status
& "$env:ProgramFiles\dc24h\bin\dc24h-maxmind.exe" install C:\Geo\ASN.tar.gz C:\Geo\City.tar.gz C:\Geo\Country.tar.gz
```

Aby pobierać aktualizacje przez konto MaxMind, wywołaj `configure ACCOUNT_ID LICENSE_FILE` z chronionym plikiem klucza. Planuj polecenie `check` w Harmonogramie zadań Windows pod kontem uprawnionym do obsługi katalogu. Polecenie `disable` usuwa zapisane dane dostępowe do aktualizacji.

## Instalacja i aktualizacja

Użyj zaufanego archiwum ZIP z wybranego commitu. Inwentarz SHA-256 wykrywa zmiany wewnątrz pakietu. Przed uruchomieniem skryptu jako administrator sprawdź pochodzenie archiwum. Rozpakuj je do nowego katalogu i uruchom w nim `./install.ps1` w PowerShellu z uprawnieniami administratora. Instalator zakłada usługę `dc24h` na koncie `NT SERVICE\dc24h`, uruchamia ją i sprawdza wersję przez prywatny potok.

- W `%ProgramFiles%\dc24h` znajdują się EXE, biblioteki DLL, WebAdmin, katalog SQL, tłumaczenia i [profil](../../packaging/windows/profile.json).
- W `%ProgramData%\dc24h` znajdują się `dc24h.json`, `api.token` i inwentarz instalacji. Pliki prywatne muszą znajdować się na lokalnym dysku, bez dowiązań i punktów ponownej analizy. Dostęp powinny mieć wyłącznie SYSTEM, Administratorzy i usługa. Nowy plik z sekretem powinien dziedziczyć ACL z tego katalogu. Jako administrator ustaw właściciela przez `icacls.exe <plik> /setowner *S-1-5-32-544`.
- Z uprawnionego konta uruchom `node "$env:ProgramFiles\dc24h\webadmin\windows-local.mjs"` i otwórz `http://127.0.0.1:5173/`, aby zobaczyć telemetrię i listę użytkowników. Po zmianie `api_token_file` w konfiguracji huba przed uruchomieniem panelu ustaw `DC24H_API_TOKEN_FILE` na bezwzględną ścieżkę do tego samego tokenu. Inni lokalni użytkownicy mogą odczytać dane tego adaptera HTTP. Używaj zaufanego hosta. Natywny most uwierzytelnia rozmówcę i sprawdza odpowiedź. Token pozostaje poza katalogiem WWW i przeglądarką.

Przed aktualizacją wykonaj kopię danych i plików prywatnych. Zamknij panel lokalny, rozpakuj nowy pakiet i uruchom jego instalator. Build 94 przyjmuje zainstalowany Build 92, 93 lub 94 z tymi samymi poziomami migracji. Instalator weryfikuje oba inwentarze, czeka na zakończenie procesu usługi, wymienia katalogi i sprawdza stan nowego huba przez skonfigurowany token. Po pomyślnej kontroli przywraca poprzedni stan usługi. Przy błędzie startu lub kontroli stanu przywraca poprzedni katalog i wznawia wcześniej działającą usługę. Zgodna aktualizacja zachowuje SQL, sekrety, ACL i konfigurację operatora. Aktualizacja między platformami i automatyczna zmiana schematu są poza zakresem tego profilu.

Instalator synchronizuje instalację, aktualizację i kopie zapasowe. Po nieoczekiwanym przerwaniu procesu sprawdź stan usługi, katalogi programu i inwentarz, zanim wznowisz pracę. Każda poprawiona rewizja Build 94 wymaga od nowa wygenerowanego ZIP i inwentarza wraz z EXE, DLL i adapterem `windows-local.mjs`. Poziomy migracji pozostają 14 dla huba i 11 dla WebAdmina.

## Kopia zapasowa i próba odtworzenia

Zainstalowany `maintenance/backup.ps1` kopiuje zarządzane pliki ProgramData i opcjonalnie wykonuje zrzut lokalnej bazy MariaDB. Zapisuje kopię i inwentarz SHA-256 w `%ProgramData%\dc24h-backups` z dostępem dla SYSTEM i Administratorów. Przechowuj chronioną kopię archiwum wydania i danych poza serwerem. Kopia zawiera klucze prywatne, poświadczenia i dane kont.

W PowerShellu z uprawnieniami administratora zatrzymaj usługę `dc24h`, zainstalowane usługi `dc24h-stage4` i `dc24h-webadmin` oraz innych klientów zapisujących do bazy. Referencje w `dc24h.json` powinny wskazywać ścieżki względne wewnątrz `%ProgramData%\dc24h`. Dla huba z bazą podaj ścieżkę bezwzględną do zaufanego katalogu klienta MariaDB. Konto musi odczytać cały schemat wraz z widokami, procedurami, wyzwalaczami i zdarzeniami. Jeśli konto huba nie ma tych uprawnień, ustaw razem `-SqlUser` i `-SqlPasswordFile`. Dla huba bez bazy pomiń opcje MariaDB.

Jeśli zainstalowano zarządzany profil Stage IV, chroniona kopia zawiera też INI i hasło SQL usługi kont, JSON usługi bramy oraz wspólny token kont. Próba odtworzenia umieszcza te pliki w `.stage4-state` wewnątrz katalogu odzyskiwania. Przy przywracaniu usług Stage IV zastosuj listy dostępu właściwe dla ich ról. Konfiguracja odwrotnego proxy i poświadczenia poza zarządzanymi katalogami wymagają osobnej kopii.

```powershell
$backup = Join-Path $env:ProgramFiles 'dc24h\maintenance\backup.ps1'
$mariaDbBin = 'C:\Program Files\MariaDB 11.4\bin'
Stop-Service dc24h
& $backup -Action Create -Name before-upgrade -MariaDbBin $mariaDbBin
& $backup -Action Verify -Name before-upgrade
```

Do próby przygotuj odizolowaną lokalną instancję MariaDB na osobnym porcie. Utwórz pusty schemat z nazwą, zestawem znaków i porządkiem sortowania zapisanymi w kopii. Włącz dedykowane konto odtwarzania i wyłącz harmonogram zdarzeń bazy. Użyj konta z uprawnieniami do inspekcji całego schematu i importu.

```powershell
& $backup -Action Restore -Name before-upgrade -RestoreName rehearsed-state `
  -RestorePort 3310 -MariaDbBin $mariaDbBin `
  -SqlUser recovery -SqlPasswordFile 'C:\ProgramData\dc24h-backups\recovery.password'
```

Polecenie zapisuje odtworzone pliki w nowym chronionym katalogu i sprawdza historię migracji w odtworzonej bazie. W oknie serwisowym połącz odtworzone dane z zachowanym pakietem wydania i odtworzoną bazą. Przed uruchomieniem usługi sprawdź uprawnienia kont SQL i dostęp NTFS dla `NT SERVICE\dc24h`. Jeśli import SQL się nie powiedzie, sprawdź lub utwórz od nowa testową bazę przed kolejną próbą.

## Wdrażanie odnowionych certyfikatów ADCS

Uruchamiaj zainstalowany `maintenance/deploy-certificate.ps1` dla skonfigurowanego nasłuchu ADCS. Przechowuj bieżący certyfikat, klucz i token w chronionym katalogu ProgramData. Klient ACME może eksportować łańcuch PEM i odpowiadający mu klucz PEM bez hasła do osobnego katalogu z dostępem dla SYSTEM i Administratorów. Skrypt sprawdza okres ważności i tożsamości DNS/IP, wymienia parę plików i uwierzytelnia żądanie przeładowania. Nowe połączenia ADCS korzystają z odnowionego certyfikatu. Aktywne połączenia zachowują swój kontekst TLS.

```powershell
$deploy = Join-Path $env:ProgramFiles 'dc24h\maintenance\deploy-certificate.ps1'
& $deploy -CertificatePem 'C:\ProgramData\dc24h-acme\hub-chain.pem' `
  -PrivateKeyPem 'C:\ProgramData\dc24h-acme\hub-key.pem'
```

Aby zaplanować odnowienie w win-acme, wybierz magazyn plików PEM z chronionym katalogiem eksportu. Ustaw krok instalacyjny Script tak, aby uruchamiał zainstalowany `pwsh.exe` z PowerShell 7 z parametrami `-NoProfile -File`, ścieżką skryptu i obiema ścieżkami PEM z przykładu. Uruchamiaj zadanie z konta uprawnionego do obsługi huba i tych plików. [Magazyn PEM w win-acme](https://www.win-acme.com/reference/plugins/store/pemfiles) · [Wtyczka Script w win-acme](https://www.win-acme.com/reference/plugins/installation/script)

Gdy hub odmówi przyjęcia nowej pary, skrypt przywróci poprzednie pliki i przeładuje działającą usługę. Po przerwaniu wdrożenia użyj `& $deploy -Recover`, aby przywrócić zachowaną parę. Jeśli odtworzenie zgłosi błąd, sprawdź katalog `.tls-deploy-pending` i stan usługi.

## Dane lokalizacji GeoLite2

Uruchamiaj `dc24h-maxmind.exe` w PowerShellu z uprawnieniami administratora. Narzędzie weryfikuje i publikuje trzy edycje GeoLite2 razem w `%ProgramData%\dc24h\maxminddb`. Przy nowych sesjach ADC i ADCS hub odczytuje z wybranego zestawu kraj i miasto bez restartu usługi. Bez zainstalowanych baz hub przyjmuje sesje bez etykiet lokalizacji.

```powershell
$geoip = Join-Path $env:ProgramFiles 'dc24h\bin\dc24h-maxmind.exe'
& $geoip install 'C:\GeoIP\GeoLite2-ASN.tar.gz' 'C:\GeoIP\GeoLite2-City.tar.gz' 'C:\GeoIP\GeoLite2-Country.tar.gz'
& $geoip status
```

Do cyklicznych aktualizacji podaj identyfikator konta MaxMind i plik z kluczem licencji dostępny wyłącznie dla administratorów. Narzędzie weryfikuje połączenia HTTPS i stosuje te same reguły pobierania i rozpakowywania co wersja linuksowa. W Harmonogramie zadań Windows można zaplanować `dc24h-maxmind.exe check` na uprawnionym koncie administratora. Polecenie `disable` usuwa konfigurację automatycznych aktualizacji i zachowuje wybrany zestaw baz.

```powershell
& $geoip configure 123456 'C:\ProgramData\dc24h-backups\maxmind.license'
& $geoip check
```

## Konfiguracja

Dla konsoli użyj `--config PLIK`. W trybie INI skopiuj `dc24h.ini.example` do pliku `dc24h.ini` w UTF-8. Przed startem wykonaj `dc24h.exe --config dc24h.ini --check-config`. Zarządzana usługa korzysta początkowo z [dc24h.example.json](../../packaging/windows/dc24h.example.json). Ścieżki względne odnoszą się do katalogu konfiguracji. Po zmianie ustawień usługi wykonaj `Restart-Service dc24h`.

- Aby używać INI w zarządzanej usłudze, dodaj w JSON `"protocol_file": "hub-policy.ini"`. Przenieś `address`, `adc_port`, `adcs_port`, `max_connections`, `hub_name` i `tls_timeout_seconds` do odpowiednich sekcji INI. Powtórz `listen` lub `adcs_listen`, aby obsłużyć jednocześnie IPv4 i IPv6. Pliki certyfikatu, klucza TLS, tokenu API i dane dostępowe do MariaDB nadal konfiguruj w JSON. Trzymaj INI i jego pliki pomocnicze w `%ProgramData%\dc24h`, aby objęła je kopia bezpieczeństwa.
- INI obsługuje limity użytkowników i udziału, MOTD, politykę czatu, wyszukiwania, transferów i ról oraz ustawienia Hublist. Osobne pliki profilu i Hublist są odczytywane przy starcie. Zmiany wprowadzone w tych plikach wymagają restartu.
- `dc24h-service-controller.exe status|start|stop|restart` zarządza zainstalowaną usługą zgodnie z uprawnieniami bieżącego konta w SCM. Do utworzenia Ownera i rejestracji poświadczeń ADC służy `dc24h-owner.exe`. Użyj osobnego pliku INI z sekcją `[database]` wskazującą lokalną bazę huba i wyłączonym uwierzytelnianiem ADC. [Polecenia Ownera](ADMIN_CORE.md)
- W `address` podaj adres IPv4 albo IPv6. Ustaw `adc_port` na zero, jeśli dopuszczasz tylko TLS. Dla ADCS ustaw odrębny dodatni `adcs_port`, `certificate` ze ścieżką do łańcucha serwera PEM i `private_key` ze ścieżką do chronionego klucza PEM. Pozostaw co najmniej jeden port. Domyślny limit negocjacji TLS to 10 sekund.
- W konsoli można pominąć `api_token_file`. Usługa wymaga wygenerowanego tokenu o długości 64 cyfr szesnastkowych do kontroli stanu. Sprawdź odczyt przez `dc24h.exe --status ŚCIEŻKA_DO_TOKENU`.
- Aby włączyć lokalną MariaDB, dodaj obiekt `database` z polami `name`, `user`, `port` i `password_file`. Użyj serwera z TLS, np. sprawdzonej wersji MariaDB 11.4.14. Dla nowej pustej bazy zatrzymaj hub i wykonaj `dc24h.exe --config PLIK --migrate` z uprawnieniami do migracji. Zwykły start wymaga spójnego schematu huba 14. Migracja WebAdmina 11 pozostaje oznaczeniem zgodności Stage IV. Odczyt stanu w Windows działa bez bazy Stage IV.
- Dla kont zarejestrowanych dodaj `account_key_file` do `database` i włącz ADCS. Podaj chroniony klucz odpowiadający istniejącym poświadczeniom, zapisany jako 64 małe cyfry szesnastkowe. Wątek SQL odświeża konta i bany. Błąd odczytu kont zawiesza uprawnienia zalogowanych kont do ponownej weryfikacji.
