# Windows Server 2019, 2022 i 2025 x64

Build 96 obsługuje Windows Server 2019, 2022 i 2025 x64. Hub współdzieli z Linuksem kod C++20 odpowiedzialny za logowanie ADC, Tiger/192, konta, czat, wyszukiwanie, transfery, bany, limity, migracje SQL i zasady TLS. Windows używa Winsock i IOCP do obsługi połączeń oraz buforów BIO do wymiany danych TLS przez gniazda z 64-bitowymi uchwytami. [Zakres testów CI dla Windows](GITHUB_CI.md#windows-server-2019--kwalifikacja-qemukvm)

Profil Windows obsługuje natywne usługi huba i WebAdmina, kopie zapasowe z odtworzeniem offline oraz wdrażanie odnowionych certyfikatów ADCS. Panel Stage IV obsługuje konta, bany, moderację, zmianę ustawień na żywo i obsługę hosta. Prywatny Remote WebAdmin obsługuje TOTP i WebAuthn oraz zapisuje stan na NTFS. [Konfiguracja usług Stage IV](STAGE_IV_DEDICATED_SERVICE.md) · [Konfiguracja Remote WebAdmin](REMOTE_GATEWAY.md)

### Różnice między wydaniami Windows Server

Dla kompilacji 17763 (2019), 20348 (2022) i 26100 (2025) obowiązuje ten sam [profil pakietu](../../packaging/windows/profile.json). Opcje huba zależą od wariantu pakietu i konfiguracji. Na każdym z tych systemów do obsługi SQL, kont i paneli administracyjnych wymagających bazy wybierz pakiet z MariaDB Connector/C.

- Hub negocjuje TLS 1.2 i 1.3 dla ADCS przez OpenSSL w wersji co najmniej 3. [Systemowy Schannel](https://learn.microsoft.com/en-us/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp-) obsługuje TLS 1.3 od Windows Server 2022. Na Server 2019 nie trzeba zmieniać ustawień Schannel dla ADCS. Jeśli przed panelem działa zewnętrzny serwer HTTPS, sprawdź jego bibliotekę TLS osobno.
- Instalator Build 95 obsługiwał tylko 2022 i 2025. Na 2019 nową instalację zacznij od Build 96. Test aktualizacji na 2019 uruchamia usługę ze zweryfikowanych plików Build 95, a następnie używa instalatora Build 96 do aktualizacji i próby wycofania.

## Kompilacja jednej rewizji

Użyj Node.js 24 oraz PowerShella od wersji 7.4. W głównym katalogu repozytorium zbuduj panel React i TypeScript oraz lokalny adapter.

```powershell
npm --prefix webadmin ci --no-audit --no-fund
npm --prefix webadmin run build
npm --prefix webadmin run build:windows
npm --prefix webadmin run build:windows-stage4
npm --prefix webadmin run build:windows-remote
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

## Logi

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

## Instalacja i aktualizacja

Użyj zaufanego archiwum ZIP z wybranego commitu. Inwentarz SHA-256 wykrywa zmiany wewnątrz pakietu. Przed uruchomieniem skryptu jako administrator sprawdź pochodzenie archiwum. Rozpakuj je do nowego katalogu i uruchom w nim `./install.ps1` w PowerShellu z uprawnieniami administratora. Instalator zakłada usługę `dc24h` na koncie `NT SERVICE\dc24h`, uruchamia ją i sprawdza wersję przez prywatny potok.

- W `%ProgramFiles%\dc24h` znajdują się EXE, biblioteki DLL, WebAdmin, katalog SQL, tłumaczenia i [profil](../../packaging/windows/profile.json).
- W `%ProgramData%\dc24h` znajdują się `dc24h.json`, `api.token` i inwentarz instalacji. Pliki prywatne muszą znajdować się na lokalnym dysku, bez dowiązań i punktów ponownej analizy. Dostęp powinny mieć wyłącznie SYSTEM, Administratorzy i usługa. Nowy plik z sekretem powinien dziedziczyć ACL z tego katalogu. Jako administrator ustaw właściciela przez `icacls.exe <plik> /setowner *S-1-5-32-544`.
- Z uprawnionego konta uruchom `node "$env:ProgramFiles\dc24h\webadmin\windows-local.mjs"` i otwórz `http://127.0.0.1:5173/`, aby zobaczyć telemetrię i listę użytkowników. Po zmianie `api_token_file` w konfiguracji huba przed uruchomieniem panelu ustaw `DC24H_API_TOKEN_FILE` na bezwzględną ścieżkę do tego samego tokenu. Inni lokalni użytkownicy mogą odczytać dane tego adaptera HTTP. Używaj zaufanego hosta. Natywny most uwierzytelnia rozmówcę i sprawdza odpowiedź. Token pozostaje poza katalogiem WWW i przeglądarką.

Przed aktualizacją wykonaj kopię danych i plików prywatnych. Zamknij panel lokalny, rozpakuj nowy pakiet i uruchom jego instalator. Instalator Build 96 obsługuje aktualizację z Build 95 przy zgodnych poziomach migracji. Instalator weryfikuje oba inwentarze, czeka na zakończenie procesu usługi, wymienia katalogi i sprawdza stan nowego huba przez skonfigurowany token. Po pomyślnej kontroli przywraca poprzedni stan usługi. Przy błędzie startu lub kontroli stanu przywraca poprzedni katalog i wznawia wcześniej działającą usługę. Zgodna aktualizacja zachowuje SQL, sekrety, ACL i konfigurację operatora. Aktualizacja między platformami i automatyczna zmiana schematu są poza zakresem tego profilu.

Instalator synchronizuje instalację, aktualizację i kopie zapasowe. Po nieoczekiwanym przerwaniu procesu sprawdź stan usługi, katalogi programu i inwentarz, zanim wznowisz pracę. Każda poprawiona rewizja Build 96 wymaga od nowa wygenerowanego ZIP i inwentarza wraz z EXE, DLL i adapterem `windows-local.mjs`. Poziomy migracji wynoszą 15 dla huba i 11 dla WebAdmina.

Uruchom `./install.ps1 -UpgradePlan` z pakietu przeznaczonego do wdrożenia, aby przed próbą aktualizacji sprawdzić obie wersje, poziomy migracji, stan usług i zmiany w plikach.

### Pierwsza instalacja z MariaDB i Stage IV

Użyj pakietu z obsługą MariaDB, Node.js 24 w `%ProgramFiles%\nodejs\node.exe` oraz działającej instancji MariaDB w pętli zwrotnej. Skopiuj [setup.example.json](../../packaging/windows/setup.example.json) do prywatnego katalogu na NTFS jako `setup.json`. Umieść tam wskazane pliki i ogranicz dostęp do konta instalatora, SYSTEM i Administratorów. Wybierz nową nazwę bazy i trzy nieużywane konta SQL. Administrator MariaDB potrzebuje uprawnień do tworzenia schematu, kont i przydzielania uprawnień.

- Skorzystaj z [przykładowego INI](../../packaging/windows/dc24h.ini.example), aby ustawić nasłuch ADC i ADCS oraz polityki huba. Zapisz łańcuch certyfikatów ADCS i klucz w plikach PEM wskazanych w `setup.json`. Instalator zapisze ścieżki bazy, uwierzytelniania i TLS w konfiguracji JSON usługi.
- Skorzystaj z [przykładowej konfiguracji Stage IV](../../packaging/windows/stage4-runtime.example.json), aby ustawić publiczny adres, SMTP i wzajemne uwierzytelnianie TLS z lokalnym proxy. Ustaw `activation` na `OWNER_WEBADMIN_PUBLIC_ACTIVATION_GO`. Instalator wygeneruje hasła SQL, klucz konfiguracji i prywatne tokeny usług.
- Podaj skrzynkę pocztową i hasło konta Owner WebAdmina. Dla konta Owner huba podaj CID klienta ADC, pseudonim, hasło konta i osobne hasło ADCS. Po uruchomieniu instalator poda identyfikator konta Owner WebAdmina.

```powershell
.\install.ps1 -Configuration C:\Private\setup.json -CheckConfiguration
.\install.ps1 -Configuration C:\Private\setup.json
```

Pierwsze polecenie sprawdza konfigurację huba i Stage IV. Drugie wykonuje oba zestawy migracji, zakłada konta Owner oraz uruchamia hub, obsługę kont, bramę i usługę konserwacji. Usługi Stage IV korzystają z automatycznego startu z opóźnieniem. Przy błędzie uruchomienia instalator usuwa usługi, schemat i konta SQL utworzone w tej próbie. Połącz publiczny serwer HTTPS z lokalną bramą według [instrukcji Stage IV](STAGE_IV_DEDICATED_SERVICE.md).

## Administracja w lokalnym WebAdmin

Użyj pakietu z obsługą bazy, bazy huba na poziomie migracji 15 i aktywnego lokalnego konta z odpowiednią rolą administracyjną oraz hasłem do WebAdmina. Dostęp lokalny działa bez rejestracji poczty etapu IV, SMTP i publicznego punktu dostępu. Adapter korzysta z istniejącej bazy huba, uprawnień ról, krótkotrwałych poświadczeń przeglądarki i historii administracyjnej.

W prywatnym katalogu na lokalnym NTFS poza katalogiem WebAdmina przygotuj INI obsługi kont wskazujący bazę zainstalowanego huba. Ustaw `[database]` zgodnie z [przykładem INI dla Windows](../../packaging/windows/dc24h.ini.example) i użyj odrębnego konta SQL z uprawnieniami do potrzebnych operacji na kontach, blokadach, audycie i ustawieniach serwisowych. W pliku INI pozostaw wyłączone uwierzytelnianie ADC. Zapisz w `local.token` 32 losowe bajty jako 64 znaki szesnastkowe. W pliku `local-webadmin.json` podaj bezwzględną ścieżkę tokenu w polu `tokenFile`, a w polach `tls.certificate` i `tls.key` zawartość plików PEM. Użyj zaufanego przez lokalną przeglądarkę łańcucha certyfikatów z `DNS:localhost` w polu nazw alternatywnych i odpowiadającego mu klucza. Ogranicz dostęp do plików INI, tokenu, hasła SQL i JSON do operatora, SYSTEM i Administratorów.

Uruchom proces obsługi kont i adapter w osobnych oknach PowerShella z podniesionymi uprawnieniami na tym samym koncie Windows. Adapter uruchom po zgłoszeniu gotowości przez proces obsługi kont.

```powershell
& "$env:ProgramFiles\dc24h\bin\dc24h-account-admin.exe" --config C:\Private\local-maintenance.ini `
  --local-serving --local-token C:\Private\local.token --enable-local-host
```

```powershell
$env:DC24H_LOCAL_ADMIN_CONFIG = 'C:\Private\local-webadmin.json'
& "$env:ProgramFiles\nodejs\node.exe" "$env:ProgramFiles\dc24h\webadmin\windows-local.mjs"
```

Otwórz `https://localhost:5173/`. W **Admin Core** wpisz identyfikator aktywnego konta i hasło do WebAdmina. Zależnie od roli panel udostępnia zarządzanie kontami i banami, historię administracyjną, edytor ustawień startowych i obsługę zainstalowanej usługi `dc24h` w SCM. Edytor obsługuje cztery ustawienia w profilu JSON lub osobnym pliku INI. Po zakończeniu prac zamknij oba procesy konsolowe.

Jeżeli hub korzysta z niestandardowego tokenu stanu, ustaw `DC24H_API_TOKEN_FILE` jak dla adaptera tylko do odczytu. Uruchamiaj po jednym panelu, ponieważ oba tryby korzystają z portu 5173. Dostęp przez prywatny Remote WebAdmin z TOTP i WebAuthn opisano w [instrukcji Remote WebAdmin](REMOTE_GATEWAY.md).

## Kopia zapasowa i próba odtworzenia

Zainstalowany `maintenance/backup.ps1` kopiuje zarządzane pliki ProgramData i opcjonalnie wykonuje zrzut lokalnej bazy MariaDB. Zapisuje kopię i inwentarz SHA-256 w `%ProgramData%\dc24h-backups` z dostępem dla SYSTEM i Administratorów. Przechowuj chronioną kopię archiwum wydania i danych poza serwerem. Kopia zawiera klucze prywatne, poświadczenia i dane kont.

W PowerShellu z uprawnieniami administratora zatrzymaj usługę `dc24h`, zainstalowane usługi `dc24h-stage4`, `dc24h-webadmin`, `dc24h-maintenance` i `dc24h-remote` oraz innych klientów zapisujących do bazy. Referencje w `dc24h.json` powinny wskazywać ścieżki względne wewnątrz `%ProgramData%\dc24h`. Dla huba z bazą podaj ścieżkę bezwzględną do zaufanego katalogu klienta MariaDB. Konto musi odczytać cały schemat wraz z widokami, procedurami, wyzwalaczami i zdarzeniami. Jeśli konto huba nie ma tych uprawnień, ustaw razem `-SqlUser` i `-SqlPasswordFile`. Dla huba bez bazy pomiń opcje MariaDB.

Zarządzana instalacja Stage IV dodaje INI i hasło SQL usługi kont, JSON bramy oraz wspólny token kont. Kopia obejmuje też skonfigurowane tokeny sterowania hubem i konserwacji, przygotowane PEM-y i historię konfiguracji w `dc24h-maintenance` oraz plik uruchomieniowy, token kont, zainicjowane rejestry i włączony dziennik incydentów Remote WebAdmin. Odtwarzanie umieszcza pliki towarzyszące w `.stage4-state` i pozostawia tokeny huba obok jego konfiguracji. Przywracaj odpowiadające sobie pliki usług, bazy, tokeny i rejestry razem. Następnie odtwórz listy dostępu NTFS właściwe dla ról i zweryfikuj ścieżki bezwzględne przed uruchomieniem usług. Konfigurację odwrotnego proxy, klienta win-acme i jego zadania zachowaj za pomocą ich własnych narzędzi.

Gdy włączony jest zarządzany profil Apache, zatrzymaj na czas kopii także `dc24h-public-proxy`. Jego aktywny certyfikat i klucz są odtwarzane w `.stage4-state/public-proxy`.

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

## Zarządzanie hostem Windows ze Stage IV

Zainstaluj Stage IV z opcją `install-stage4.ps1 -EnableMaintenance` i uruchom `dc24h-maintenance` razem z usługami kont i WebAdmin. Usługa konserwacji weryfikuje bieżącą sesję Stage IV w usłudze kont. Administrator może przeglądać ustawienia i stan usługi. Właściciel może uruchomić, zatrzymać i zrestartować hub, sprawdzić i zapisać limit połączeń, limit bezczynności, poziom logowania i język, przywrócić poprzednią wersję ustawień, wdrożyć źródła certyfikatów TLS i zarządzać bazami GeoLite2. Zapisane ustawienia profilu JSON i zarządzanego INI zaczną obowiązywać po restarcie.

Widok audytu rejestruje żądania właściciela dotyczące usługi huba, zapisu i przywracania konfiguracji startowej, certyfikatów i harmonogramu odnowień. Po przerwaniu operacji wpis może zachować stan rozpoczęty do czasu weryfikacji wyniku przez operatora. Dostęp do poświadczenia audytu mają usługi kont i konserwacji.

Z przeglądarki można przesłać komplet trzech archiwów GeoLite2 lub ustawić cykliczne pobieranie z MaxMind. Usługa konserwacji sprawdza termin aktualizacji i przechowuje licencję z dostępem dla SYSTEM i Administratorów. Aby korzystać z tego harmonogramu, pozostaw usługę `dc24h-maintenance` uruchomioną.

W widoku źródeł certyfikatów własny zestaw Windows używa plików `certificate.pem` i `key.pem` w podkatalogu `custom` wskazanego katalogu przygotowawczego. Wybór taki jak `/windows-acme/example.org` odczytuje te same pliki spod `acme\example.org` dla danego celu. Utwórz te katalogi i pliki z dostępem dla SYSTEM i Administratorów. Zachowaj te same nazwy DNS i adresy IP w nowym pliku PEM. WebAdmin HTTPS domyślnie zarządza certyfikatem lokalnego połączenia z wzajemnym TLS. Po włączeniu poniższego profilu Apache zarządza certyfikatem publicznym.

Przy wymianie certyfikatu lokalnego usługa konserwacji sprawdza nową parę w zainstalowanym środowisku TLS Node.js przed zapisaniem konfiguracji bramy.

Aby sterować win-acme ze Stage IV, przygotuj w Harmonogramie zadań Windows zadanie `\dc24h\ADCS renewal` uruchamiane jako SYSTEM. Ustaw jedną akcję wskazującą `%ProgramFiles%\win-acme\wacs.exe` z argumentem `--renew` i skonfiguruj opisany wyżej skrypt wdrażania plików PEM. Chroń konfigurację harmonogramu i pliki eksportu listami dostępu administratora. Administrator i właściciel mogą sprawdzić gotowość. Właściciel może włączyć, wyłączyć lub zlecić uruchomienie zadania. Po jego zakończeniu odśwież panel, aby zobaczyć wynik i ostatnie potwierdzone przeładowanie ADCS.

Po zainstalowaniu z opcjami `-EnableMaintenance` i `-EnableHubControl` właściciel zalogowany przez ADC może również zmieniać ustawienia certyfikatów i odnawiania. Usługa kont ponownie weryfikuje zarejestrowanego właściciela ADC i używa osobnego tokenu konserwacji do przekazania poleceń.

### Zarządzany publiczny HTTPS w Apache

1. Zainstaluj Apache 2.4 w `%ProgramFiles%\Apache24` i zarejestruj usługę poleceniem `httpd.exe -k install -n dc24h-public-proxy`. Ustaw konto usługi `NT SERVICE\dc24h-public-proxy`. Daj SYSTEM i Administratorom kontrolę nad katalogiem Apache, a kontu proxy odczyt i wykonywanie. Skieruj logi do osobnego katalogu z prawem zapisu dla tego konta. Usługa korzysta ze stałego polecenia `httpd.exe -k runservice`. [Apache w Windows](https://httpd.apache.org/docs/2.4/platform/windows.html)
2. Skonfiguruj wirtualny host z nazwą i portem publicznego `origin` Stage IV oraz nasłuchem na tym porcie również na pętli zwrotnej. Ustaw `SSLCertificateFile` i `SSLCertificateKeyFile` na `certificate.pem` i `key.pem` w `%ProgramData%\dc24h-public-proxy`. Daj kontu proxy odczyt i wykonywanie w tym katalogu oraz odczyt obu plików PEM. Zachowaj kontrolę administracyjną nad katalogiem i plikami dla SYSTEM i Administratorów. Osobno skonfiguruj wzajemny TLS i reguły tras Stage IV. Sprawdź i uruchom wirtualny host z początkowym certyfikatem publicznym. [Konfiguracja proxy Stage IV w Windows](STAGE_IV_DEDICATED_SERVICE.md)
3. W prywatnym katalogu `%ProgramData%\dc24h-maintenance` zapisz `public-proxy.json` z treścią `{"schema":1,"profile":"apache24"}`. Daj dostęp wyłącznie SYSTEM i Administratorom. Widok WebAdmin HTTPS wybierze źródło publiczne z `certificates\public-webadmin`. Usługa konserwacji sprawdza konfigurację, przeładowuje Apache i weryfikuje odcisk certyfikatu przez lokalne TLS z publiczną nazwą hosta. Gdy wdrożenie się nie powiedzie, przywraca i weryfikuje poprzednią parę.
4. Dla publicznego certyfikatu Apache w win-acme użyj skryptu `maintenance\deploy-public-certificate.ps1 -CertificatePem PLIK -PrivateKeyPem PLIK`. Po przerwanym wdrożeniu uruchom go z `-Recover`. Publiczny certyfikat proxy oraz zaufanie lokalnego połączenia z bramą są zarządzane osobno.

## Konfiguracja

W konsoli podaj `--config PLIK` najwyżej raz. Pliki tokenów, klucza uwierzytelniania ADC i hasła bazy muszą mieć oddzielne ścieżki. W trybie INI skopiuj `dc24h.ini.example` do pliku `dc24h.ini` w UTF-8. Przed startem wykonaj `dc24h.exe --config dc24h.ini --check-config`. Zarządzana usługa korzysta początkowo z [dc24h.example.json](../../packaging/windows/dc24h.example.json). Ścieżki względne odnoszą się do katalogu konfiguracji. Po zmianie ustawień usługi wykonaj `Restart-Service dc24h`.

- Aby używać INI w zarządzanej usłudze, dodaj w JSON `"protocol_file": "hub-policy.ini"`. Przenieś `address`, `adc_port`, `adcs_port`, `max_connections`, `hub_name` i `tls_timeout_seconds` do odpowiednich sekcji INI. Powtórz `listen` lub `adcs_listen`, aby obsłużyć jednocześnie IPv4 i IPv6. Pliki certyfikatu, klucza TLS, tokenu API i dane dostępowe do MariaDB nadal konfiguruj w JSON. Trzymaj INI i jego pliki pomocnicze w `%ProgramData%\dc24h`, aby objęła je kopia bezpieczeństwa.
- INI obsługuje limity użytkowników i udziału, MOTD, politykę czatu, wyszukiwania, transferów i ról oraz ustawienia Hublist. Osobne pliki profilu i Hublist są odczytywane przy starcie. Zmiany wprowadzone w tych plikach wymagają restartu.
- `dc24h-service-controller.exe status|start|stop|restart` zarządza zainstalowaną usługą zgodnie z uprawnieniami bieżącego konta w SCM. Do utworzenia Ownera i rejestracji poświadczeń ADC służy `dc24h-owner.exe`. Użyj osobnego pliku INI z sekcją `[database]` wskazującą lokalną bazę huba i wyłączonym uwierzytelnianiem ADC. [Polecenia Ownera](ADMIN_CORE.md)
- Konsola przyjmuje wspólne opcje nasłuchu, limitów użytkowników, limitów czasu i logów wymienione w `--help`. Polecenie `--show-configuration` pokazuje publiczne ustawienia startowe, a `--check-config` sprawdza konfigurację, profil i pliki TLS przed startem.
- Polecenia `dc24h.exe --config PLIK --backup-database PLIK` i `--restore-database PLIK` obsługują wspólny natywny format bazy huba. Zapisuj kopię w prywatnym katalogu NTFS i odtwarzaj ją do przygotowanej pustej bazy huba. Skrypt `backup.ps1` obejmuje też stan zależnych usług etapu IV i Remote WebAdmin.
- W `address` podaj adres IPv4 albo IPv6. Ustaw `adc_port` na zero, jeśli dopuszczasz tylko TLS. Dla ADCS ustaw odrębny dodatni `adcs_port`, `certificate` ze ścieżką do łańcucha serwera PEM i `private_key` ze ścieżką do chronionego klucza PEM. Pozostaw co najmniej jeden port. Domyślny limit negocjacji TLS to 10 sekund.
- W konsoli można pominąć `api_token_file`. Usługa wymaga wygenerowanego tokenu o długości 64 cyfr szesnastkowych do kontroli stanu. Sprawdź odczyt przez `dc24h.exe --status ŚCIEŻKA_DO_TOKENU`.
- Aby włączyć lokalną MariaDB, dodaj obiekt `database` z polami `name`, `user`, `port` i `password_file`. Użyj serwera z TLS, np. sprawdzonej wersji MariaDB 11.4.14. Dla nowej pustej bazy zatrzymaj hub i wykonaj `dc24h.exe --config PLIK --migrate` z uprawnieniami do migracji. Opcja `--migrate-database` jest równoważna `--migrate`. Polecenie `--check-database` sprawdza połączenie, a `--database-status` pokazuje wersję schematu, liczbę oczekujących migracji i stan ostatniej migracji. Zwykły start wymaga spójnego schematu huba 15. Migracja WebAdmina 11 pozostaje oznaczeniem zgodności Stage IV. Odczyt stanu w Windows działa bez bazy Stage IV.
- Dla kont zarejestrowanych dodaj `account_key_file` do `database` i włącz ADCS. Podaj chroniony klucz odpowiadający istniejącym poświadczeniom, zapisany jako 64 małe cyfry szesnastkowe. Wątek SQL odświeża konta i bany. Błąd odczytu kont zawiesza uprawnienia zalogowanych kont do ponownej weryfikacji.
