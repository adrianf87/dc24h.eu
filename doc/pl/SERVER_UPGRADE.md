# Aktualizacja offline — RC.2 Build 96

[Windows Server 2019, 2022 i 2025 x64 — instalacja i aktualizacja](WINDOWS.md)

**Stan: implementacja eksperymentalna, NO-GO do użycia produkcyjnego przed kwalifikacją.** Zobacz [audyt i warunki odbioru](SERVER_UPGRADE_AUDIT.md). Hub i WebAdmin mają odrębne numery wersji migracji.

## Metadane i ścieżka aktualizacji do Build 96

Manifest Linuksa umożliwia bezpośrednią aktualizację z Build 94 i Build 95.
Profil Windows obsługuje aktualizację z Build 95 przy zgodnych poziomach migracji.
Użyj inwentarza, programów huba, instalatora, usługi kont oraz pakietów WebAdmina
z Build 96. Docelowy poziom migracji huba wynosi 15, a WebAdmina 11.
[Manifest Linuksa](../../config/upgrades/0.9.20-rc.2+build.96.json) · [Profil Windows](../../packaging/windows/profile.json)

### Build 96 i ręczna zgoda na uruchomienie oraz wycofanie

Przed decyzją Ownera o dopuszczeniu danej rewizji Build 96 do prywatnego
pilotażu zdalnego WebAdmina zapisz platformę, SHA commitu, identyfikatory
i numery prób CI, sumę kontrolną pakietu oraz wyniki testów izolacji
i odtworzenia wymienionych poniżej.

- [ ] Sprawdź wymagane zadania CI dla danego SHA. W kompilacji kandydata uruchom
  `ctest --test-dir build --output-on-failure --no-tests=error -R '^(project[.]metadata|beta[.]release[.]gate|remote[.]gateway[.]config|remote[.]pilot[.]preflight|apache2[.]remote[.]gateway)$'`.
  Sprawdź, czy wykonano każdy z wymienionych testów przewidzianych dla platformy,
  i sprawdź wyniki testów WebAdmina. Zweryfikuj wspólne SHA programów, inwentarza
  i zasobów WebAdmina oraz poziomy migracji 15 i 11. [Instrukcja CI](GITHUB_CI.md)
- [ ] Przejrzyj inwentarz instalacji. W Linuksie sprawdź `remote-main.mjs`,
  `remote-private-init.mjs`, `remote-mfa-tool.mjs` i
  `remote-passkey-recovery.mjs` w `/opt/dc24h/webadmin/dist` oraz oba prywatne
  wzory konfiguracji w `/opt/dc24h/config`. Osobno zainstalowany portal zaktualizuj
  z tego samego commitu komponentem CMake `WebAdmin`.
  W Windows sprawdź przetestowany ZIP, inwentarz i ręcznie
  uruchamianą usługę `dc24h-remote`. Potwierdź nasłuch na adresie loopback
  i brak prywatnych tras w publicznym vhoście Stage IV. [Instrukcja bramy](REMOTE_GATEWAY.md)
- [ ] W izolacji zweryfikuj certyfikat serwera i test wstępny bez poświadczeń
  poleceniem `dc24h-remote-pilot-check --ca-file PLIK`. Sprawdź logowanie z MFA,
  wylogowanie, cofnięcie uprawnień podczas sesji i wpisy audytu zawierające
  wyłącznie informacje o zdarzeniach. Sprawdź awarię i powrót prywatnego API.
  Potwierdź, że statystyki znikają na czas awarii i wracają dopiero po nowym
  autoryzowanym odczycie. W pilotażu SSH zweryfikuj klucz serwera i nasłuch
  tunelu na adresie loopback stacji roboczej. [Procedura pilotażu](REMOTE_PILOT.md)
- [ ] Przećwicz wycofanie i zapisz decyzję Ownera GO/NO-GO dla danej rewizji
  i środowiska. Pozostaw pilotaż wyłączony, jeśli któryś z wymaganych testów
  jest w toku lub zakończył się niepowodzeniem.

Aby wycofać aktualizację, zatrzymaj prywatną bramę i zamknij tunel SSH.
Odtwórz zestaw zgodnych programów, zasobów WebAdmina, konfiguracji i stanu
usług z zatwierdzonej wersji. Jeśli aktualizacja huba zmieniła SQL, przywróć
pasującą bazę i uprawnienia ze sprawdzonej kopii. Zachowaj najnowszy rejestr
zużytych kroków TOTP dla każdego pozostawionego sekretu, aktualne unieważnienia
kluczy dostępu, stan limitów i łańcuch prywatnego audytu. Jeśli dostępny jest
wyłącznie starszy stan zabezpieczeń, pozostaw bramę zatrzymaną do czasu
odzyskania stanu przez operatora. Sprawdź zaufanie do certyfikatu, MFA,
uprawnienia i ciągłość audytu przed ponowną zgodą Ownera na uruchomienie.
[Odzyskiwanie w Linuksie](#mechanizm) · [Odzyskiwanie w Windows](WINDOWS.md)

## Metadane i ścieżka aktualizacji do Build 95

Manifest Build 95 obsługuje bezpośrednią aktualizację z Build 94. Użyj inwentarza
z programami huba, instalatora, usługi kont i pakietami WebAdmina dla Build 95.
Instalator stosuje migrację huba 15, zachowuje poziom 11 po stronie WWW i
uzupełnia granty zarządzanych kont MariaDB dla moderacji oraz kolejki e-mail.
[Manifest Build 95](../../config/upgrades/0.9.20-rc.2+build.95.json)

## Metadane i ścieżka aktualizacji do Build 94

[Manifest Build 94](../../config/upgrades/0.9.20-rc.2+build.94.json) dopuszcza
bezpośrednią aktualizację z Build 93. Pakiet instalacyjny korzysta z inwentarza
Stage IV bieżącej rewizji i poziomów migracji 14 dla huba oraz 11 dla WebAdmina.

## Metadane i ścieżka aktualizacji do Build 93

[Manifest Build 93](../../config/upgrades/0.9.20-rc.2+build.93.json) obejmuje bezpośrednią
aktualizację z Build 92 na Debianie i Ubuntu. Przygotuj inwentarz Stage IV z rewizji Build 93,
programy huba i instalatora, pakiety WebAdmina, tłumaczenia PL/US oraz konfigurację usługi.
Poziomy migracji wynoszą 14 dla huba i 11 dla WebAdmina.

## Metadane i ścieżka aktualizacji do Build 92

[Manifest Build 92](../../config/upgrades/0.9.20-rc.2+build.92.json) dopuszcza
bezpośrednią aktualizację z Build 87, 88, 89, 90 i 91. Użyj inwentarza Stage IV
z docelowego checkoutu, razem z programami huba, pakietami WebAdmina,
oboma katalogami tłumaczeń i wygenerowaną konfiguracją usługi. Wydanie
używa migracji huba 14 i WebAdmina 11. Na Bullseye przygotuj zestaw
narzędzi należący do roota przed zbudowaniem docelowego instalatora.
[Profil Debian 11](INSTALLATION.md#debian-11-amd64)

## Metadane i ścieżka aktualizacji do Build 90

[Manifest Build 90](../../config/upgrades/0.9.20-rc.2+build.90.json) dopuszcza bezpośrednią aktualizację z Build 87, 88 i 89.

## Metadane i ścieżka aktualizacji do Build 89

[Manifest Build 89](../../config/upgrades/0.9.20-rc.2+build.89.json) dopuszcza bezpośrednią aktualizację z Build 87 i 88.

## Metadane i ścieżka aktualizacji do Build 88

Inwentarz instalacji Stage IV wymienia razem hub, usługę kont, obie wersje WebAdmina oraz angielski i polski katalog komunikatów huba. Ta rewizja korzysta z migracji natywnej 14 i migracji WebAdmina 11.

- Kreator WWW i instalator offline korzystają z [manifestu Build 88](../../config/upgrades/0.9.20-rc.2+build.88.json). Akceptuje on buildy 20–41 RC.1 i buildy 42–88 RC.2 ze zgodnym inwentarzem i historią migracji. Build 87 można zaktualizować bezpośrednio.
- Inwentarz Stage IV instaluje odświeżanie kont i banów w `/opt/dc24h/bin/dc24h`, zgodną usługę kont i `dc24h-owner` oraz przebudowany panel i pakiet API Stage IV. Dla osobnej instalacji WebAdmina zbuduj i zainstaluj zasoby Vite z tego samego commita przez komponent CMake `WebAdmin`. Hub używa dotychczasowych uprawnień SQL do odczytu. [Uwierzytelnianie ADC](ADC_AUTHENTICATION.md)
- Zbuduj `dc24h-install` z docelowej rewizji Build 88, aby uzyskać poprawione komunikaty wycofywania aktualizacji offline. Z tej samej rewizji zainstaluj komponent CMake `WebAdmin`, który aktualizuje prywatną stronę `remote.html` i jej zasoby. [Budowanie instalatora](INSTALLATION.md) · [Zasoby WebAdmin](WEBADMIN.md)
- Poprawki INF i TLS znajdują się w przebudowanym programie `/opt/dc24h/bin/dc24h`. Ten sam inwentarz obejmuje stronę publicznego WebAdmina i pakiet API Stage IV. Do osobnej instalacji lokalnego panelu służy komponent CMake `WebAdmin`.
- Aktualizuj razem hub, `dc24h-owner` i pakiet bootstrap Stage IV z tego samego commita Build 88. Instalator używa istniejącego inwentarza tych plików, także przy aktualizacji wcześniejszej rewizji Build 88. Aktualizacja z zachowaniem danych zachowuje zarejestrowane hasła. Nowa rejestracja wymaga osobnego hasła do ADCS.
- Inwentarz Stage IV obejmuje niezależny kontroler `/opt/dc24h/bin/dc24h-service-controller` oraz przykłady jednostki, sysusers i reguły Polkit w `/opt/dc24h/config`. Przykłady służą do ręcznej konfiguracji na hostach z jednostką `dc24h.service`. Przy konfiguracji ustaw `ExecStart` na ścieżkę zainstalowanego kontrolera. Stage IV używa wspólnej jednostki `dc24h.eu.service`.
- Build 88 kopiuje `remote-main.mjs` i trzy prywatne narzędzia odzyskiwania z `webadmin/dist-server` do `/opt/dc24h/webadmin/dist`. Poprawka ważności danych o zdarzeniach znajduje się w `remote-main.mjs`. Zbuduj hub i pakiety WebAdmin Stage IV z tego samego commita. Wzory lokalnego vhosta Apache i jednostki systemd trafiają do `/opt/dc24h/config` do ręcznej konfiguracji. Zatrzymaj bramę przed aktualizacją. Instalator sprawdza bieżący inwentarz przed zastąpieniem pakietu. [Zdalny WebAdmin](REMOTE_GATEWAY.md)
- Kreator WWW kompiluje hub i pakiety WebAdmin Stage IV oraz sprawdza pliki instalacji przed zatrzymaniem usług. Instalator offline sprawdza ten sam zestaw przed próbą odtworzenia SQL. Sprawdzenie obejmuje również szablon jednostki systemd huba i oba pliki `messages.tsv`. Obie ścieżki instalują przygotowane wcześniej pakiety.
- Instalator terminalowy przygotowuje i sprawdza te pliki przed zapisaniem rekordu instalacji. Sprawdza stan bramy Remote WebAdmin przed zapisem rekordu lub resetem przerwanej instalacji.
- Obie ścieżki aktualizacji nanoszą zarządzane ustawienia nasłuchu, usług i bazy na istniejący `dc24h.ini`. Zachowują ustawienia operatora, w tym limity połączeń, poziom logowania i język. Instalator zapisuje wynikowy plik w nowym inwentarzu.

## Uwagi dotyczące instalacji Build 87

- Kreator WWW i instalator offline korzystają z manifestu Build 87 dla huba i WebAdmina. Akceptuje on buildy 20–41 RC.1 oraz buildy 42–87 RC.2 ze zgodnym inwentarzem instalacji i historią migracji. Build 86 można zaktualizować bezpośrednio przy poziomie migracji 14 dla huba i 11 dla WebAdmina. [Manifest Build 87](../../config/upgrades/0.9.20-rc.2+build.87.json)
- Poprawka Zarządzania wymaga nowego programu `/opt/dc24h/bin/dc24h` i przebudowanego pakietu Vite z tego samego commita Build 87. Inwentarz Stage IV wymienia plik wykonywalny, także przy aktualizacji wcześniejszego commita Build 87. Dla lokalnego WebAdmina przebuduj i zainstaluj zasoby Vite przez komponent CMake `WebAdmin`. [Zarządzanie WebAdmin](WEBADMIN_MANAGEMENT.md#rc2-build-87) · [Instalacja zasobów WebAdmin](WEBADMIN.md)
- Dla strony Użytkownicy zainstaluj nowy `/opt/dc24h/bin/dc24h` i odpowiadające mu pakiety WebAdmina za pomocą inwentarza Stage IV. Jeśli uruchamiasz osobny lokalny WebAdmin, przebuduj jego zasoby Vite i lokalny adapter API z tego samego commita. [Użytkownicy WebAdmin](WEBADMIN_USERS.md#rc2-build-87)
- Przy aktualizacji panelu użyj inwentarza Stage IV, aby wymienić skompilowany hub, pakiet konserwacyjnego WebAdmina oraz bramę i pakiet panelu Stage IV z tego samego commita. [Panel WebAdmin](WEBADMIN_DASHBOARD.md#rc2-build-86)
- Zainstaluj hub i pliki WebAdmina z tego samego commita Build 87. Po ponownym uruchomieniu procesu konserwacji potwierdź dostęp w Admin Core i użyj tego konta do operacji konserwacyjnych. [API administracyjne](ADMIN_API.md#rc2-build-86)
- Zaktualizuj razem hub, usługę kont, zasoby WebAdmina i inicjalizator Stage IV. Migracja 14 zachowuje historię kicków w `dc24h_live_kick_audit`. Jeśli uprawnieniami SQL zarządza zewnętrzny administrator, przed uruchomieniem Build 87 nadaj obu usługom natywnym uprawnienia `SELECT, INSERT, UPDATE (outcome)` do tej tabeli. [Moderacja na żywo](LIVE_BANS.md)
- Zainstaluj skompilowany hub, obie wersje WebAdmina i pliki `languages/us/messages.tsv` oraz `languages/pl/messages.tsv` z tej samej rewizji, aby zaktualizować polecenia wyciszania, przetłumaczone odpowiedzi i monitoring. [Wyciszenie](MUTE.md)
- Nowo skompilowany program `/opt/dc24h/bin/dc24h` zawiera poprawkę przyczyny zamknięcia Ban Core i logowania `event=banned`, poprawkę przyczyny zamknięcia Kick i logowania `event=kicked` oraz wcześniejsze poprawki filtrów wyszukiwania, Feature Routing, walidacji ADC RES, Result Routing, Active/Passive i Search Security. Inwentarz Stage IV obejmuje wymianę wcześniejszej rewizji Build 87 i zapisuje nowe SHA Git. [Ban Core](BAN_CORE.md) · [Kick](KICK.md) · [Filtry wyszukiwania](SEARCH_FILTERS.md) · [Feature Routing](FEATURE_ROUTING.md) · [ADC RES](ADC_RES.md) · [Result Routing](RESULT_ROUTING.md) · [Active/Passive](ACTIVE_PASSIVE.md) · [Search Security](SEARCH_SECURITY.md)
- Rekord aktualizacji identyfikuje rewizję źródeł Build 87 pełnym SHA Git. Program kwalifikacji Stage III, polecenia dowodowe Beta i preflight odzyskiwania w C++20 są celami testowymi CMake. Aktualizacja offline kompiluje hub i WebAdmin z `BUILD_TESTING=OFF`.
- Build 87 udostępnia opcjonalne cele `dc24h-public-stage2-preflight` i `dc24h-remote-pilot-check` z `BUILD_TESTING=OFF`. CMake instaluje je do samodzielnego użytku. Aktualizacja Stage IV korzysta z inwentarza zarządzanych plików usługi.
- Natywne testy CTest i narzędzia CI są celami testowymi CMake. Instalator aktualizacji buduje i instaluje hub oraz WebAdmin z tego samego checkoutu Build 87, korzystając z inwentarza instalacji Stage IV.
- Natywne testy CI odczytują JUnit przez Expat i weryfikują archiwa ZIP GitHuba przez libzip. Do kompilacji testów na Debianie lub Ubuntu potrzebne są pakiety `libexpat1-dev`, `libzip-dev` i `pkg-config`. Instalator aktualizacji offline kompiluje z opcją `BUILD_TESTING=OFF`.
- `ctest --test-dir build --output-on-failure -R '^beta\.(08\.|09\.)'` uruchamia testy raportów i odzyskiwania dla Build 87. Test odtworzenia stanu WebAdmina wymaga Node.js i zależności zainstalowanych przez `npm ci` w katalogu `webadmin/`.
- `ctest --test-dir build --output-on-failure -R '^beta\.(04\.stage4\.|05\.stage(1|4)\.)'` uruchamia natywne testy kwalifikacyjne etapów I i IV. Próby odtworzenia i wycofania aktualizacji wymagają serwera i klienta MariaDB. Test SMTP wymaga `msmtp` i `openssl`. Rozszerzone pomiary wydajności i publikowane pomiary rollbacku działają na Ubuntu w GitHub Actions.
- CTest uruchamia w C++ testy prywatnego API Unix, zdalnej bramy Apache i bramki pomiarowej uwierzytelnionych żądań. Test z odizolowaną bazą MariaDB sprawdza egzekwowanie zapisanych banów za pomocą programu w C++.
- CTest uruchamia bezpośrednio w C++ testy `adcs.crypto`, `adcs.reload`, `chat.anti_flood.process`, `apache2.https` i `apache2.https.proxy`. Test przeglądarkowy zainstalowanego WebAdmina korzysta z tej samej odizolowanej instancji testowej Apache.
- CTest uruchamia w C++ testy procesowe RCM, RES, SCH, STA/QUI i transportu ADCS. Testy używają OpenSSL i `nlohmann-json3-dev`. Ustaw `DC24H_REQUIRE_IPV6_LOOPBACK=1`, aby wymagać pokrycia IPv6 w testach RCM i ADCS.
- `ctest -R '^adc\.process$'` uruchamia sześć przypadków walidacji strumienia ADC w C++. Obejmują fragmentację i łączenie ramek, odbiór po błędach składni i przekroczeniu rozmiaru ramki, niezależność buforów klientów oraz poufność dzienników.
- `ctest -R '^adc\.msg\.process$'` uruchamia test procesowy MSG w C++ przez ADC i ADCS. Obejmuje fragmentację ramek, odbiór po błędach składni, odrzucanie wiadomości i poufność dzienników. Test wymaga OpenSSL.
- CTest uruchamia bezpośrednio w C++ test routingu CTM, odzyskiwania połączeń i prywatności przez ADC i ADCS. Ustaw `DC24H_REQUIRE_IPV6_LOOPBACK=1`, aby wymagać pokrycia IPv6. Test CTM wymaga OpenSSL i pakietu `nlohmann-json3-dev`.
- `ctest -R '^adc\.login\.process$'` uruchamia w C++ test logowania gości przez ADC i ADCS. Obejmuje listę użytkowników, odrzucanie logowania, limity czasu i obsługę klientów, którzy wolno odczytują odpowiedzi. Do prób z ncdc potrzebny jest pakiet `libsqlite3-dev`.
- Instalator wymienia zapisany w inwentarzu `dc24h.eu.service` lub wycofuje zapisane w inwentarzu osobne jednostki ze starszych instalacji. Kreator WWW uruchamia `dc24h.eu.service` po konfiguracji, a przy wycofaniu aktualizacji odtwarza poprzednie pliki usług i stan ich włączenia.
- Systemd uruchamia program nadzorujący w C++ pod ścieżką `/opt/dc24h/bin/dc24h-service`. Inwentarz instalacji zapisuje plik wykonywalny, a aktualizacja usuwa poprzedni skrypt nadzorujący ujęty w inwentarzu. Natywny instalator bezpośrednio odczytuje plan plików i przeprowadza próbę odtworzenia bazy w instancji pomocniczej. Certyfikaty obsługuje `/opt/dc24h/bin/dc24h-install-support`. Przy aktualizacji ze starszej instalacji instalator dodaje program do inwentarza i usuwa dotychczasowy skrypt certyfikatów po weryfikacji inwentarza.
- Aktualizacja instaluje natywne programy mostu WebAdmina, preflightu i odnawiania TLS. Inwentarz wycofuje wcześniejsze, zweryfikowane skrypty mostu i MaxMindDB. Przed aktualizacją zainstaluj `libarchive-dev` i `zlib1g-dev`.
- Jeśli działa zarządzane odnawianie TLS, wyłącz timer i zatrzymaj jednostki TLS na czas wymiany. Przed ponowną aktywacją zainstaluj nowe jednostki, drop-in ADCS i wskaż dotychczasową ścieżkę hooka na nowe binarium. Zweryfikuj gotowość w WebAdminie. [Odnowienie TLS](TLS_AUTO_RENEWAL.md)
- Jeśli korzystasz ze statycznej witryny Apache HTTPS, zastosuj szablon Build 58 z dotychczasową domeną, katalogiem zasobów i ścieżkami certyfikatu. Sprawdź konfigurację przed przeładowaniem Apache. [Apache2 HTTPS](APACHE2_HTTPS.md)
- Aktualizacja korzysta z katalogu domowego zapisanego w `/etc/dc24h/installer.json`. Starsze instalacje zachowują dotychczasowe ścieżki. Kopia plików obejmuje `hub/` i `webadmin/` w instalacjach z zapisanym katalogiem domowym.
- Na kopii testowej sprawdź istniejący INI za pomocą huba Build 87 z opcją `--check-config`. Użyj tej samej wartości `DC24H_CONNECTION_LOG` co przy uruchomieniu. Przed startem Build 87 zmień niepoprawne nazwy UTF-8 i odwołania do tych nazw. [Konfiguracja](CONFIGURATION.md)
- Build 58 odzyskuje własne gniazda po nieplanowanym zatrzymaniu. Jeśli wcześniejszy proces pozostawił gniazdo, zweryfikuj, że jest nieaktywne, i usuń je przed startem API. [Własność gniazda i odzyskiwanie](API.md#własność-zatrzymywanie-i-błędy)
- Sprawdź pliki hasła bazy, tokena API i klucza ADC. Ścieżki muszą prowadzić przez zaufane katalogi bez dowiązań symbolicznych. Potwierdź historię poleceniem `--database-status` na kopii bazy. Pole `timeout` ogranicza całe wykonanie migracji. [Baza danych](DATABASE.md) · [Odzyskiwanie historii](DATABASE_MIGRATIONS.md#odzyskiwanie-historii)
- W kreatorze WWW wybierz tę samą bazę albo kopię do pustej bazy, aby zachować konta, role, hasła, e-maile, istniejące mapowania, poświadczenia i klucz ADC, konfigurację SMTP, historię i bany. Konta bez poświadczenia ADC wymagają ustawienia hasła ADC. Wariant świeżej bazy tworzy jedno nowe wspólne konto Ownera.
- Kreator WWW uruchamia usługi po aktualizacji; tryb offline poniżej ich nie uruchamia. Tryb offline pozostaje ograniczony do starszego profilu z osobnymi kontami Owner i trzema zarządzanymi lokalnymi kontami SQL; nie jest ścieżką dla instalacji WWW z jednym zewnętrznym kontem SQL lub jednym wspólnym Ownerem.
- Przetestuj aktualizację na kopii. Sprawdź `systemctl status dc24h.eu.service`, logowanie Ownera przez ADCS, kod WebAdmina oraz zapisany inwentarz. Przejrzyj lokalne drop-iny przed aktualizacją. Przy wycofaniu przywróć razem pliki, bazę, klucze i stan włączenia usług sprzed aktualizacji.

## Zakres i wymagania

- Dedykowana instalacja na Debianie lub Ubuntu przygotowana w trybie terminalowym lub z plikiem konfiguracji, z istniejącym prywatnym installer.json, jednym bieżącym rekordem SQL i inwentarzem. Użyj tego samego pliku konfiguracji, domen, portów, kont i hasła SQL. Obie opcje resetu muszą być false. Tryb nie obsługuje zmiany hosta, nazw kont ani zdalnej bazy. Trzy dotychczasowe konta usług SQL muszą mieć wyłącznie host localhost i uprawnienia ograniczone do tej bazy. Baza MariaDB musi być dedykowana dc24h.
- MariaDB z lokalnym uwierzytelnianiem root przez socket pod /run. Na czas aktualizacji wyłącz nasłuch TCP, binlog, scheduler zdarzeń i replikację; zatrzymaj wszystkich klientów SQL, także lokalnych. Klaster Galera nie jest obsługiwany. Nie uruchamiaj usług ani innych instalatorów w trakcie.
- Przygotuj oddzielną, pustą, jednorazową instancję MariaDB z tą samą wersją oraz ustawieniami `character_set_server` i `collation_server` co instancja źródłowa. Użyj innego katalogu danych, socketu pod `/run` i tylko schematów systemowych. Wyłącz TCP, binlog oraz zdarzenia. Ustawienia sprawdzisz przez `SELECT @@GLOBAL.character_set_server, @@GLOBAL.collation_server;`. MariaDB zapisuje porządek sortowania połączenia w definicjach procedur porównywanych podczas próby. Dane z kopii są poufne. Po zakończeniu bezpiecznie usuń instancję testową zgodnie z polityką kopii.
- Zatwierdzony czysty checkout Git, Node.js 24 LTS, wszystkie wymagane pakiety już zainstalowane oraz miejsce na kilka kopii SQL i archiwum plików. Tryb nie instaluje pakietów apt. Zachowaj dodatkową kopię poza hostem.
- Wyłącz witrynę Apache Stage IV, przeładuj Apache, zatrzymaj hub i trzy usługi WebAdmin/bridge/auth (oraz dawne jednostki) i sprawdź stan. Drop-iny, nieznane lub zmienione pliki zarządzane blokują aktualizację. Zachowaj listę aktywnych/włączonych usług przed oknem serwisowym. Nie uruchamiaj ich automatycznie.

## Polecenia (najpierw w izolowanym środowisku testowym)

Przed uruchomieniem poleceń skompiluj `dc24h-install` z katalogu wersji docelowej. [Kompilacja instalatora](INSTALLATION.md#kompilacja-instalatora)

Przykładowy socket jest tylko przykładem, operator musi przygotować własną instancję:

```sh
sudo ./build-installer/dc24h-install --config /root/install-dc24h.conf --upgrade-plan
sudo ./build-installer/dc24h-install --config /root/install-dc24h.conf --upgrade-prepare \
  --upgrade-scratch-socket /run/dc24h-upgrade-test/mariadb.sock --allow-legacy-inventory
# Po zakończeniu kwalifikacji przygotuj NOWĄ pustą instancję scratch.
sudo ./build-installer/dc24h-install --config /root/install-dc24h.conf --upgrade \
  --upgrade-scratch-socket /run/dc24h-upgrade-test/mariadb.sock \
  --allow-legacy-inventory --confirm-upgrade
```

Plan odczytuje bieżącą wersję i weryfikuje pliki, które aktualizacja ma zastąpić lub usunąć. W JSON `file_checks.destination_issues` wskazuje ścieżki i przyczyny odmowy, a `file_checks.npm_issue` pokazuje ewentualny problem z inwentarzem npm. Flaga `--allow-legacy-inventory` działa także przy planowaniu. Przygotowanie i wykonanie aktualizacji ponawiają weryfikację. Czytnik konfiguracji może ograniczyć prawa do 0600. Prepare buduje hub i wszystkie pakiety Stage IV WebAdmin z inwentarza, zapisuje prywatną kopię SQL i plików oraz wykonuje próbę na instancji pomocniczej bez zmiany produkcyjnej bazy ani plików usług. Apply odmawia ponownej destrukcyjnej instalacji już zapisanego SHA. Ponawia kwalifikację, kontroluje źródło, instaluje kod i dopiero potem przebudowuje bazę. Inwentarz Build 5 rejestrował z `node_modules` wyłącznie `.package-lock.json`. Flaga `--allow-legacy-inventory` pozwala zastąpić całe drzewo npm po wykonaniu kopii zapasowej w tej starszej instalacji.

## Mechanizm

1. Kopia pełnego SQL (tabele, procedury, triggery i zdarzenia), plików oraz prywatnego stanu trafia do root-only /var/backups/dc24h/<baza>-upgrade-*/. Kopia uprawnień trzech kont usług również jest prywatna (grants.json). Sumy i faza są zapisane w upgrade.json. Weryfikowana jest możliwość odtworzenia SQL i zgodność archiwum plików.
2. Odtworzenie oryginału w instancji testowej, porównanie logicznego zrzutu danych i wykonanie migracji. Następnie odtworzenie czystego schematu z katalogów migracji, porównanie DDL, import danych ze zmigrowanej kopii oraz kontrola danych, liczników AUTO_INCREMENT i kluczy obcych. Przy przenoszeniu historii kicków w v14 instalator porównuje każdy pierwotny wpis audytu z wpisem w tabeli docelowej. Pozostałe przypadki zmniejszenia liczby wierszy lub usunięcia tabeli wymagają jawnie zweryfikowanej transformacji.
3. Kod i pliki usług są wymieniane po weryfikacji wcześniejszego hasha. Usuwane są wyłącznie wycofane, wcześniej zarejestrowane niesekretne pliki kodu z dozwolonych katalogów. Sekrety i nieznane pliki poza npm pozostają chronione; niezgodność pliku zarządzanego blokuje operację. Npm jest dedykowanym drzewem wymienialnym; nowy manifest zapisuje jego pliki i linki (hash celu linku, nie zawartości). Pakiety systemowe i zewnętrzne certyfikaty pozostają zarządzane przez operatora.
4. Po udanej próbie docelowa baza jest usuwana i odtwarzana z przygotowanego dumpu czystego schematu i pełnych danych. Weryfikacja porównuje dane przed uruchomieniem bootstrapu, który odnawia uprawnienia. Identyfikator instalacji, konta Owner, klucze, dane i historia pozostają. Nowe SHA Git nawet przy tej samej etykiecie tworzy rekord upgrade. Nie włącza usług.
5. Przy obsłużonym błędzie po rozpoczęciu wymiany próbuje przywrócić oryginalny SQL i archiwum, przenosi nieudaną instalację do prywatnej kwarantanny i odtwarza dokładnie zapisane granty trzech kont i sprawdza --database-status poprzedniego huba. Przerwanie procesu przez SIGKILL, brak zasilania lub nieudany rollback wymaga ręcznego odzyskania dopasowanej kopii; stan journal nie jest dowodem sprawności usług. Nie restartuj na częściowym stanie.

Sygnały SIGINT i SIGTERM przerywają zapytania do źródłowej bazy, zrzuty SQL
i polecenia archiwizacji plików podczas przygotowania. Instalator obsługuje
przerwanie po zakończeniu trwającego polecenia zapisującego do bazy. Klient
MariaDB ogranicza pojedyncze oczekiwanie na blokadę metadanych lub InnoDB
do 30 sekund. Przed zapisem kopii instalator synchronizuje katalog nadrzędny
miejsca odzyskiwania. Podczas wycofywania po porównaniu plików z archiwum
synchronizuje systemy plików, na których odtworzył dane. Przed użyciem kopii po
przerwaniu aktualizacji sprawdź dziennik i zapisane sumy.

## Ograniczenia kwalifikacji

Implementacja nie została jeszcze sprawdzona na rzeczywistej parze MariaDB/systemd. Wymaga testów aktualizacji A/B, wymuszonej awarii w każdym kroku, sprawdzenia uprawnień, integralności plików oraz ADC/ADCS i WebAdmin po kontrolowanym restarcie. Nie wspiera automatycznej zmiany konfiguracji ani niestandardowego DDL; zachowanie złożonych grantów i recovery po awarii hosta wymaga osobnego testu. Wynik przygotowania offline nie jest zgodą na produkcję.
