# Instalacja na Debian / Ubuntu

[Windows Server 2022 i 2025 x64 — instalacja i aktualizacja](WINDOWS.md)

Dla istniejącej instalacji z tym samym rekordem i parametrami zobacz eksperymentalny [tryb aktualizacji offline](SERVER_UPGRADE.md). Nie zastępuj go destrukcyjnym resetem.

## Kompilacja instalatora

Uruchom poniższe polecenia w sprawdzonym katalogu repozytorium. Zbudują instalator w C++20 i jego narzędzie Stage IV przed kompilacją całego serwera.

```sh
sudo apt-get update
sudo apt-get install git build-essential cmake libssl-dev libcurl4-openssl-dev libutf8proc-dev nlohmann-json3-dev iproute2
cmake -S src/operations/installer -B build-installer -DCMAKE_BUILD_TYPE=Release
cmake --build build-installer --parallel --target dc24h-install
```

### Debian 11 amd64

Użyj profilu Bullseye w maszynie wirtualnej Debian 11. Najpierw skonfiguruj
podpisane repozytoria Bullseye i końcowe archiwum `bullseye-security`.
Wsparcie Debian 11 LTS zakończyło się w sierpniu 2026 r. [Informacje o wydaniu Bullseye](https://www.debian.org/releases/bullseye/)

Użyj tego wpisu dla archiwum bezpieczeństwa w źródłach APT gościa.

```text
deb [check-valid-until=no signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://archive.debian.org/debian-security bullseye-security main
```

```sh
sudo bash scripts/install-bullseye-toolchain.sh
sudo apt-get install libcurl4-openssl-dev libutf8proc-dev iproute2
export PATH="/opt/dc24h-bullseye/bin:$PATH"
export CMAKE_TOOLCHAIN_FILE=/opt/dc24h-bullseye/share/dc24h/cmake/bullseye.cmake
cmake -S src/operations/installer -B build-installer -DCMAKE_BUILD_TYPE=Release
cmake --build build-installer --parallel "$(nproc)" --target dc24h-install
```

Instalator terminalowy, kreator WWW i aktualizator offline wybierają na
Debianie 11 ten zestaw należący do roota. Zainstalowany hub i instalator
korzystają z profilu w `/opt/dc24h-bullseye`. Biblioteki libcurl i MariaDB
Connector/C używają zależności swoich pakietów Debiana. [Zakres CI](GITHUB_CI.md#debian-11-bullseye)

## Instalator w przeglądarce

Na Debianie lub Ubuntu z systemd przygotuj Apache2, MariaDB, Node.js 24 LTS z npm oraz konto z uprawnieniami do utworzonej wcześniej bazy MariaDB. Konto SQL potrzebuje uprawnień do tabel i procedur w tej bazie. Uruchom instalator w terminalu jako root.

```sh
sudo ./build-installer/dc24h-install
```

Wybierz `1` dla HTTPS albo `2` dla HTTP. Domyślny tryb to HTTPS. Przy HTTPS wybierz certyfikat własny lub Let's Encrypt, podaj domenę WebAdmin i katalog certyfikatu. Dla Let's Encrypt domyślny katalog to `/etc/letsencrypt/live/<domena>` z plikami `fullchain.pem` i `privkey.pem`. Dla własnego certyfikatu możesz użyć `cert.pem` albo `fullchain.pem` oraz `privkey.pem`. Certyfikat musi zawierać domenę w DNS SAN i być zaufany przez przeglądarkę.

Otwórz wypisany adres tymczasowego kreatora Apache i wprowadź kod z terminala. Kreator korzysta z osobnego portu, także podczas aktualizacji. Jeśli zapora przepuszcza tylko wybrane porty, możesz wskazać port kreatora przez `--setup-port PORT`. Kreator i zainstalowany WebAdmin używają wybranego protokołu. HTTP przesyła formularze i dane logowania bez szyfrowania.

- Przy nowej instalacji podaj host, port, nazwę pustej bazy, login i hasło konta SQL. Dane logowania WebAdmin obejmują adres e-mail i konto SMTP do wysyłania jednorazowych kodów.
- Kreator WWW tworzy jedno wspólne konto Ownera dla huba i WebAdmina. Wybierz jeden login, osobne hasła do WebAdmina i ADCS oraz adres e-mail do kodów logowania. Hub weryfikuje PID i CID klienta, a CID przechowuje w bieżącej sesji. WebAdmin wymaga kodu z e-maila przy każdym logowaniu, również pierwszym. Tryb terminalowy i plik konfiguracyjny obsługują osobne konta Ownera.
- Możesz zachować domeny, ustawić nową wspólną domenę albo podać oddzielne domeny WebAdmin i huba. Wybierz źródło i katalog certyfikatu dla każdej usługi. Jeśli w trybie automatycznym hub nie ma odpowiedniego certyfikatu, instalator tworzy certyfikat self-signed dla ADCS i podaje jego odcisk w adresie połączenia.
- Przy aktualizacji wybierz wydanie docelowe i sposób użycia bazy. Możesz zaktualizować obecną bazę, skopiować dane do pustej bazy albo użyć pustej bazy bez danych. W dwóch ostatnich trybach podaj również dane starej bazy do kopii zapasowej. Przy zachowaniu danych pozostają konta i konfiguracja poczty, także wcześniej utworzone osobne konta Ownera (nie są automatycznie scalane). Wariant z pustą bazą prosi o jedno nowe wspólne konto.

Przed aktualizacją instalator sprawdza istniejący rekord i inwentarz oraz zapisuje kopię bazy i zarządzanych plików pod `/var/backups/dc24h/`. Aktualizacja obsługuje dedykowany schemat dc24h z tabelami InnoDB i dostarczonymi procedurami. Menu korzysta z manifestów wydania. Dodatkowe zaufane checkouty możesz przekazać przez `--release-source KATALOG`.

Zbuduj cel `dc24h-install-support` przed wygenerowaniem manifestu. Dla nowej wersji dołącz migracje do `database/migrations/` lub `database/stage4/` oraz zaktualizuj inwentarz w `src/operations/installer/stage4.cpp`, jeśli zmienia się lista instalowanych plików. Wygeneruj manifest poleceniem `./build-installer/dc24h-install-support upgrade-manifest --source . --from-version WERSJA`. Parametr `--from-version` można powtórzyć dla każdej obsługiwanej wersji źródłowej.

## Instalacja huba ADC/ADCS i WebAdmin

Instalator przygotowuje instalację testową na świeżym Debianie lub Ubuntu z systemd. Wymaga uprawnień root, sprawdzonego checkoutu, Node.js 24 LTS z npm (domyślnie /opt/node24-release), certyfikatów TLS z kluczami, dostępu do MariaDB i działającego konta SMTP. Dla istniejącej instalacji stosuj [procedurę migracji i wycofania](REBRAND_MIGRATION.md).

```sh
# Tryb interaktywny w terminalu
sudo ./build-installer/dc24h-install --terminal

# Alternatywnie: tryb bez pytań, po ręcznym uzupełnieniu nowego pliku
sudo install -m 600 -o root -g root config/install-dc24h.conf.example /root/install-dc24h.conf
sudoedit /root/install-dc24h.conf
sudo ./build-installer/dc24h-install --config /root/install-dc24h.conf --check-config
sudo ./build-installer/dc24h-install --config /root/install-dc24h.conf
```

Skopiuj [przykład konfiguracji](../../config/install-dc24h.conf.example) do nowego prywatnego pliku; nie nadpisuj istniejących poświadczeń. Format UTF-8: KEY=value, bez ekspansji powłoki i otaczających cudzysłowów. Puste wiersze i komentarze rozpoczynające się od # są dozwolone. Nieznane i powtórzone klucze są odrzucane. Plik musi być zwykłym plikiem należącym do root, bez dowiązania symbolicznego, nie większym niż 64 KiB; instalator ogranicza zbyt szerokie uprawnienia do 0600. Nie dodawaj go do Git. Do identyfikacji wydania i automatycznego wykrywania interfejsu używane są Git i iproute2. Tryb `--check-config` sprawdza ustawienia, wersję Node 24, metadane wydania i kolizje endpointów bez instalacji pakietów, kompilacji serwera, resetu ani połączeń z SQL/SMTP. Może ograniczyć prawa pliku do 0600; nie sprawdza zaufania TLS, dostępności nasłuchu ani usług zewnętrznych.

### Ustawienia instalatora

| Obszar | Klucze i wartości domyślne |
| --- | --- |
| Budowanie | `NODE_DIR=/opt/node24-release`, `BUILD_JOBS=auto` (liczba logicznych CPU z nproc), `INSTALL_MISSING_PACKAGES=true` zezwala na instalację brakujących pakietów apt bez pytania. |
| WebAdmin | `WEBADMIN_DOMAIN`, `WEBADMIN_PUBLIC_IPV4`, `WEBADMIN_BIND_IPV4=auto` i `WEBADMIN_PORT`. Domyślne `WEBADMIN_HTTPS=true` używa `WEBADMIN_TLS_FULLCHAIN` i `WEBADMIN_TLS_PRIVATE_KEY`. Ustaw `WEBADMIN_HTTPS=false` dla HTTP. Standardowe porty Apache to 443 dla HTTPS i 80 dla HTTP. |
| Hub ADC/ADCS | `HUB_REUSE_WEBADMIN=true` współdzieli domenę i publiczny IPv4 oraz umożliwia użycie certyfikatu WebAdmin w trybie HTTPS. Przy HTTP ustaw `HUB_TLS_FULLCHAIN` i `HUB_TLS_PRIVATE_KEY`, jeśli certyfikat ADCS jest w innym miejscu niż `/etc/letsencrypt/live/<domena-huba>/`. Domyślne porty to `HUB_ADC_PORT=1511` i `HUB_PORT=1512`. |
| MariaDB | `MARIADB_HOST=127.0.0.1`, `MARIADB_PORT=3306`, `MARIADB_SOCKET=/run/mysqld/mysqld.sock` (dla TCP: none), `MARIADB_DATABASE=dc24h`, `MARIADB_HUB_USER=dc24h_hub`, `MARIADB_ROOT_USER=root`. Puste hasło administratora przy lokalnym uwierzytelnianiu przez socket. |
| SMTP | `SMTP_HOST`, `SMTP_USERNAME`, `SMTP_PASSWORD`; domyślnie `SMTP_PORT=465`, `SMTP_SSL=true` (bezpośredni TLS, msmtp tls_starttls off). Dla STARTTLS ustaw `SMTP_SSL=false`; puste `SMTP_PORT` dobierze 587 (465 dla bezpośredniego TLS). Można podać jawny port dostawcy. Sprzeczne wartości `SMTP_SSL` i starszego `SMTP_STARTTLS` są odrzucane. |
| Podsumowanie | Opcjonalne `CREDENTIALS_OUTPUT_FILE` — bezwzględna ścieżka do pliku .txt, np. /root/dc24h-credentials.txt; pusta wartość oznacza brak pliku. |

Domyślnie WebAdmin oraz oba protokoły huba korzystają z interfejsu WAN IPv4. Wartości `auto`, `wan`, `0.0.0.0` lub puste oznaczają automatyczny wybór IPv4 interfejsu. Przy `HUB_REUSE_WEBADMIN=true` pusty `HUB_BIND_IPV4` dziedziczy adres nasłuchu WebAdmin. Za NAT podaj publiczny IPv4 osobno. Sprawdź DNS, routing, firewall, porty i certyfikaty. Backend WebAdmin i API huba pozostają prywatne.

`HUB_BIND_IPV6=auto` włącza dodatkowy nasłuch huba, jeśli aktywny interfejs ma stabilny adres IPv6. Możesz podać przypisany adres IPv6 bez nawiasów, `::` dla wszystkich interfejsów IPv6 albo `none` dla samego IPv4. ADC i ADCS używają ustawionych portów TCP w obu rodzinach. Skieruj rekord AAAA domeny huba na adres IPv6 i udostępnij porty w zaporze IPv6.

Jeśli pominiesz `HUB_ADC_PORT`, instalator wybierze pierwszy z portów `1511`, `1512` i `1513` spoza ustawionych portów WebAdmin i ADCS. Ustaw `HUB_ADC_PORT=none`, aby udostępnić wyłącznie ADCS. Przy wznowieniu lub aktualizacji instalacji ze starszym rekordem instalator może dodać port ADC i adres IPv6 do zapisanych ustawień.

### Profil i katalog domowy huba

Nazwę widoczną dla użytkowników ADC i ADCS podaj w kreatorze WWW, w terminalu lub w pliku konfiguracji jako `HUB_NAME=Polska`. Nazwa może mieć do 64 bajtów UTF-8. Przy pustej nazwie instalator używa domeny huba. Domyślną ścieżkę wyprowadza z nazwy. Dla `Polska` będzie to `/var/lib/dc24h.eu/polska`, a dla `Polska Północ` — `/var/lib/dc24h.eu/polska-polnoc`. Własną ścieżkę podaj w instalatorze lub przez `HUB_HOME=/srv/dc24h/moj-hub`. Użyj bezwzględnej ścieżki bez spacji. Istniejące katalogi w tej ścieżce muszą należeć do roota i być dostępne dla obu usług.

Aby zmienić nazwę, opis lub temat w WebAdminie, wybierz **Hub na żywo**, kliknij **Odśwież** i zapisz profil z aktualnym hasłem. Klienci ADC i ADCS otrzymują nazwę i opis w informacji o hubie, a temat jako wiadomość huba. Instalacja nadal używa dotychczasowego katalogu domowego.

Instalator zapisuje profil w `hub/state/hub-profile.ini`. Przy ręcznej edycji zatrzymaj usługę i zachowaj kolejność wierszy `name=`, `description=` i `topic=`. Opis i temat mogą mieć po 256 bajtów UTF-8 w jednym wierszu. Pusta wartość czyści pole. W samodzielnej konfiguracji ustaw `name`, `description` i `topic` bezpośrednio w sekcji `[hub]` pliku `dc24h.ini`.

| Ścieżka względem katalogu domowego huba | Zawartość |
| --- | --- |
| `hub/dc24h.ini` | Konfiguracja ADC i ADCS |
| `hub/motd` | Opcjonalna publiczna wiadomość wyświetlana klientom po powitaniu |
| `hub/state/` | Publiczny profil huba, hasło bazy, token API i klucz ADC |
| `ssl/hub/`, `ssl/webadmin/` | Osobne ustawienia certyfikatów ADCS i WebAdmin HTTPS |
| `webadmin/private/`, `webadmin/auth/`, `webadmin/mail/` | Konfiguracja WebAdmina, usługi kont i SMTP |

Edytuj `hub/motd` jako root i zrestartuj `dc24h.eu.service`, aby wczytać plik. Użyj tekstu UTF-8/NFC do 4096 bajtów. Jeśli chcesz wyświetlić nagłówek `MOTD:`, wpisz go w pliku. Hub zachowuje wcięcia, puste wiersze i końcowy znak nowego wiersza. Żeby ukryć komunikat, opróżnij plik lub go usuń. Podczas aktualizacji instalator korzysta z zapisanych ścieżek, także dla instalacji sprzed Build 29. Kopiuje dotychczasowe `hub/motd.txt`, jeśli brakuje `hub/motd`.

### Certyfikaty TLS

W kreatorze WWW można wybrać źródło i katalog certyfikatu osobno dla huba ADCS i WebAdmina HTTPS. Po instalacji wybierz **Ustawienia → Ustawienia certyfikatów**, aby zobaczyć domenę, źródło i wybrany katalog każdej usługi. Owner może zmienić wybór w aktywnej sesji WebAdmin.

Dla własnego certyfikatu umieść jako root pliki `fullchain.pem` i `privkey.pem` w `ssl/hub/staged/` lub `ssl/webadmin/staged/`. Nadaj kluczowi uprawnienia `0600`. Dla Let's Encrypt podaj katalog Certbota `/etc/letsencrypt/live/<nazwa-certyfikatu>`, na przykład `/etc/letsencrypt/live/panel.example.org-0001`. Hub i Apache czytają certyfikaty ze swoich katalogów `current/`. Pliki Let's Encrypt pozostają w katalogach Certbota.

Po zapisaniu wyboru lub odnowieniu go przez Certbota zrestartuj `dc24h.eu.service` dla ADCS lub przeładuj `apache2` dla WebAdmina HTTPS. W pliku konfiguracji instalatora możesz podać odrębne `HUB_TLS_FULLCHAIN` i `HUB_TLS_PRIVATE_KEY` także przy wspólnej domenie.

### Katalogi hubów

W WebAdminie otwórz **Ustawienia → Katalogi hubów**. Owner może włączyć obsługę katalogów, podać publiczny adres huba i zarządzać numerowanymi pozycjami rejestracji. Każda pozycja ma osobne pola adresu i portu. Domyślny limit to 5 pozycji i można ustawić go od 1 do 50. Domyślny interwał wynosi 21600 sekund. Wartość `0` wyłącza automatyczną rejestrację. Odpowiedzi ADC PING mają osobny przełącznik. [Polecenia huba](HUB_COMMANDS.md#numerowane-pozycje-rejestracji)

Zgłoszenia pod adresy `adc://` i `adcs://` uzgadniają ADPING i wysyłają `HINF`. Dla `http://` i `https://` hub wysyła `IINF` w żądaniu POST. Użyj publicznego adresu rejestracji dostawcy. Jeśli pominięto ścieżkę HTTP, domyślna to `/register`. Domyślne porty to 1511 dla ADC i ADCS, 80 dla HTTP i 443 dla HTTPS. Połączenia ADCS i HTTPS weryfikują certyfikat serwera. WebAdmin pokazuje wynik ostatniej próby dla każdego adresu. [Specyfikacja ADC PING](https://adc.sourceforge.io/ADC-EXT.html#_ping_pinger_extension), [Format rejestracji HTTP w dokumentacji uhub](https://www.uhub.org/doc/config.html)

Instalator zapisuje ustawienia w `hub/state/hublist.ini` i ustawia publiczny adres ADCS wybrany podczas instalacji. W konfiguracji samodzielnej użyj sekcji z przykładowego INI. Podaj listę `targets` rozdzieloną spacjami w `[hublist]` albo osobne pozycje w `[hublist.entries]`, np. `1 = adcs://registry.example.org 2501`. Znak `-` oznacza brak adresu lub portu w numerowanej pozycji. Nazwa i opis pochodzą z profilu huba, liczby użytkowników i udziałów z aktywnych sesji, a limit użytkowników z obowiązującej konfiguracji. Pola limitów udziałów, slotów i podłączonych hubów są pomijane, gdy hub nie egzekwuje takiego limitu. Dostępność, ocenę i geolokalizację ustala katalog.

### Dwa niezależne konta Owner

- WebAdmin Owner: WEBADMIN_OWNER_LOGIN, WEBADMIN_OWNER_EMAIL (domyślnie admin@dc24h.eu, zapisywany małymi literami), WEBADMIN_OWNER_PASSWORD. Konto aktywuje się po pierwszym logowaniu z kodem e-mail; nie może zostać zarejestrowane do logowania ADC.
- Ustaw `HUB_OWNER_LOGIN` i `HUB_OWNER_PASSWORD` dla konta huba. Jeśli podasz `HUB_OWNER_CID` (39 znaków, końcówka A/I/Q/Y), ustaw też osobne `HUB_OWNER_ADC_PASSWORD`. Pusty CID pozwala zarejestrować hasło później przez `dc24h-owner --hub-enroll-owner`, przekazując hasło konta w `--password-file` i hasło ADCS w `--adc-password-file`.
- Hasła Ownerów i ADCS wymagają co najmniej 15 znaków, `MARIADB_HUB_PASSWORD` co najmniej 20, a `SMTP_PASSWORD` co najmniej 12. Użyj różnych haseł jednowierszowych z co najmniej ośmioma różnymi znakami i bez otaczających spacji.
- Opcjonalne podsumowanie root:root 0600 zawiera hasła obu Ownerów, ADCS (po rejestracji) i konta SQL huba. Traktuj je jak sekret. Klucz ADC `hub/state/adc.key` i kopię SQL przechowuj osobno. Po zmianie hasła Hub Owner odtwórz poświadczenie ADC i zrestartuj hub, ponieważ uwierzytelnianie korzysta z migawki startowej.

### Wznowienie i reset

Przy ponowieniu używaj tych samych endpointów, ścieżek TLS, loginów, parametrów bazy oraz dotychczasowych haseł i CID. Prywatny /etc/dc24h/installer.json zawiera identyfikator i sekrety instalacji; różnice planu są zgłaszane przez instalator. Nie usuwaj go ręcznie podczas zwykłego wznowienia.

**Reset jest destrukcyjny, nie jest aktualizacją ani rollbackiem.** Wyłącznie dla przerwanej, nieaktywnej instalacji po wykonaniu i sprawdzeniu kopii danych oraz prywatnego stanu można użyć `--reset-install` albo `RESET_EXISTING_INSTALL=true`. Instalator odmawia, gdy witryna Apache etapu IV jest włączona lub sprawdzane jednostki są aktywne albo mają drop-iny. Reset usuwa m.in. katalogi konfiguracji, stan huba/WebAdmin, pliki programów, jednostki i rekord instalacji. Nie ogranicza się do usunięcia JSON-a.

Reset SQL to oddzielna opcja. Domyślne `MARIADB_RESET_EXISTING=false` chroni obcą niepustą bazę przed wyczyszczeniem w trybie bez pytań. Po jawnej zgodzie (w trybie interaktywnym lub przez `MARIADB_RESET_EXISTING=true`) instalator wykonuje kopię SQL pod /var/backups/dc24h/, opcjonalnie eksportuje dotychczasowych użytkowników bez roli owner (MARIADB_IMPORT_EXISTING_USERS=true), usuwa wszystkie obiekty wskazanej bazy i odtwarza schemat. Import zachowuje m.in. weryfikatory haseł, e-maile, tożsamości i bany. Konto jest pomijane tylko wtedy, gdy dokładnie te same bajty nazwy już istnieją, także przy konflikcie z nowo utworzonym WebAdmin Owner albo Hub Owner. Zaimportowane tożsamości ADC wymagają ponownej rejestracji hasła z nowym kluczem. W trybie resetu instalacji lub bazy bootstrap może zmienić hasło istniejącego konta SQL huba. Nie używaj resetu na działającej instalacji lub współdzielonej bazie.

Migracje Stage IV 0005 i 0006 obsługują rozdzielone konta Owner i inwentarz instalacji: dc24h_installed_releases, dc24h_schema_versions, dc24h_installed_files. Zobacz [migracje bazy](DATABASE_MIGRATIONS.md). Inwentarz zapisuje wersje, ścieżki i metadane plików; hasze sekretów są pomijane.

### Aktywacja po przygotowaniu

Dopiero po odrębnej zgodzie Ownera i kontroli DNS, routingu, SMTP, TLS oraz portów wykonaj na zatwierdzonym hoście jako root:

```sh
systemctl enable --now dc24h.eu.service
a2enmod ssl headers rewrite proxy proxy_http
a2ensite dc24h-stage4-webadmin
apache2ctl configtest && systemctl reload apache2
```

Użyj wypisanego adresu `adc://` dla gości, `adcs://` dla połączeń TLS i kont zarejestrowanych oraz wybranego adresu HTTP lub HTTPS dla WebAdmin. [Procedury Stage IV](STAGE_IV_DEDICATED_SERVICE.md) opisują dodatkową kwalifikację SMTP. Przygotowanie instalacji ani test statyczny nie oznaczają zgody na produkcję.

### Pierwsze logowanie po instalacji

Po aktywacji wykonaj poniższe próby w instalacji testowej. Użyj adresów
wyświetlonych dla zainstalowanych usług. Zapisz SHA źródeł i wersję klienta
razem z wynikiem.

1. Sprawdź, czy `systemctl is-active dc24h.eu.service` zwraca `active`.
2. Jeśli włączono ADC, połącz się z wyświetlonym adresem `adc://`, używając
   nowej nazwy gościa. Sprawdź nazwę huba i listę użytkowników w kliencie.
3. Otwórz wyświetlony adres `adcs://` i sprawdź zaufanie do certyfikatu lub
   odcisk podany przez instalator. Zaloguj się nazwą Hub Ownera oraz jego
   osobnym hasłem ADCS. W trybie terminalowym lub z plikiem konfiguracyjnym
   najpierw zarejestruj hasło ADCS, jeśli pole CID Ownera pozostało puste.
   Kreator WWW używa wspólnej nazwy Ownera oraz ustawionego dla niego hasła
   ADCS. [Rejestracja hasła ADCS](ADC_AUTHENTICATION.md)
4. Otwórz adres zainstalowanego WebAdmina. Podaj nazwę i hasło WebAdmin
   Ownera, następnie wprowadź kod z wiadomości e-mail. Sprawdź, czy po
   zalogowaniu otwiera się strona konta. [WebAdmin](WEBADMIN.md)

## Budowanie do lokalnych testów

Zbuduj 0.9.20-rc.2+build.96 do lokalnych testów i uruchom hub na adresie loopback. Przy aktualizacji z Twilight lub zastanej instalacji systemd skorzystaj z [instrukcji migracji i wycofania](REBRAND_MIGRATION.md).

**alpha-0.8.5 Ban Core:** [Trwałe blokady wejścia kont/CID/IP](BAN_CORE.md) dodają jawny schemat v8, dodawanie/cofanie z hasłem, egzekwowanie ze startu i wygaśnięcie. Admin Core ma dziesięć poleceń; users.ban/blocks.manage działają. Zastępuje wcześniejsze opisy v7/planowanych banów.

**alpha-0.8.2 Operators:** [Spis zespołu i lokalne tworzenie/przekazanie własności](OPERATORS.md) zastępują wcześniejsze ograniczenia bootstrap/przekazania Ownera. Schemat v7 i zwykła ochrona Ownera pozostają.

**alpha-0.8.1 Permissions:** [model siedmiu ról i uprawnień](PERMISSIONS.md) dodaje nazwane klucze, jawne rangi, ograniczone delegacje VIP, kick gości i transakcyjne zmiany roli. Jawna migracja v7 rozszerza role kont bez zmiany wcześniejszego SQL. Mute, bany, audyt i zapis konfiguracji mają definicje polityki; ich silniki pozostają planowane. Globalne limity obowiązują też Ownera.

**alpha-0.7.15 Configuration:** [startowe ustawienia bazy i logowania](DATABASE_AUTH_CONFIGURATION.md) dodają wspólne dziedziczenie timeoutów, zakresy także przy wyłączonym logowaniu, bezpieczny podgląd --show-configuration i stronę Konfiguracja EN/PL tylko do odczytu. Migawki nie zawierają poświadczeń ani prywatnych ścieżek; zmiany wymagają sprawdzenia i restartu. CI sprawdza cztery logiczne CPU na runner i używa nproc bez stałego limitu workerów. Nie czekamy na zdalne CI.

**alpha-0.7.13 Database Resilience:** [jawne odnowienie połączenia i niezależne limity czasu](DATABASE_RESILIENCE.md) dodają pojedynczą próbę reconnect w wątku właściciela, ponowną walidację pliku hasła oraz ochronę przed powtarzaniem SQL i zastąpieniem aktywnej transakcji. Schemat v6 i migawki uwierzytelniania pozostają. CI korzysta z runnerów GitHub-hosted Ubuntu 24.04; nie czekamy na jego zakończenie. Ten wpis zastępuje wcześniejsze opisy braku reconnect.

**Etap dostarczony w alpha-0.3.12:** [Limits](LIMITS.md) dodaje konfigurowalne limity sesji/użytkowników wspólne dla ADC/ADCS, ograniczone limitem połączeń. SessionManager transakcyjnie sprawdza pojemność; LoginHub odrzuca pełny rejestr przed przygotowaniem powitania/listy przez ISTA 211 i własne IQUI. Rezerwacje closing liczą się aż do sprzątania. Starsze opisy zachowują zakres historyczny.

**Etap dostarczony w alpha-0.2.10:** [Bezpieczeństwo negocjacji](NEGOTIATION_SECURITY.md) dodaje limity oczekujących sesji, łączne budżety wejścia do gotowości i wspólne limity prób przed INF/Tiger. Opisy historyczne poniżej zachowują pierwotny zakres.

**Etap dostarczony w alpha-0.2.9:** [STA/QUI](ADC_STATUS.md) dodaje walidację semantyki statusów/rozłączeń, kontrolowany routing B/D/E/F, dokładniejsze błędy i ograniczone końcowe ISTA/własne IQUI. Opisy historyczne poniżej zachowują zachowanie pierwotnych wersji.

**Integracja dostarczona w alpha-0.2.8:** [Logowanie gości](ADC_LOGIN.md) podłącza state/SUP/SID/INF/Tiger do rzeczywistego reaktora C++ TCP/TLS, z ograniczonym uporządkowanym wyjściem, unikalnością nick/CID, listą obecności i pełnymi testami ncdc NORMAL/reconnect. Historyczne opisy poniżej zachowują pierwotny zakres; wzmianki o planowanym podłączeniu/wyjściu/logowaniu dotyczą wcześniejszych wersji. Konta/hasła, czat, wyszukiwanie i przekazywanie transferów pozostają planowane.

Systemy docelowe: Debian 12/13 oraz Ubuntu 22.04/24.04/26.04 LTS. Zakres rzeczywistej weryfikacji podaje [TESTING.md](TESTING.md).

```sh
sudo apt-get update
sudo apt-get install build-essential cmake git libutf8proc-dev libgcrypt20-dev libssl-dev libcurl4-openssl-dev libmaxminddb-dev libarchive-dev zlib1g-dev openssl ncdc libmariadb-dev nlohmann-json3-dev libexpat1-dev libzip-dev pkg-config
git clone --branch main https://github.com/adrianf87/dc24h.eu.git
cd dc24h.eu
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
./build/dc24h --language pl --help
./build/dc24h --language pl --listen 127.0.0.1:1511
```

Uruchamiaj jako zwykły użytkownik. Program działa na pierwszym planie i kończy po Ctrl+C/SIGTERM. Nie tworzy PID-file, nie zmienia firewalla, nie instaluje i nie uruchamia usługi. [Bezpieczeństwo systemu](SYSTEM_SECURITY.md) dodaje przykład Type=simple z pełną ścieżką ExecStart, zablokowanym użytkownikiem i stderr w journalu. Budowanie nie włącza tej jednostki.

ADCS wymaga certyfikatu i klucza z prawami odczytu dla konta usługi. Hub może korzystać z osobno skonfigurowanego [odnawiania TLS](TLS_AUTO_RENEWAL.md). W przykładach lokalnych Apache2 jest opcjonalny. Publiczna brama etapu IV działa oddzielnie z Apache2, Node.js i MariaDB. Zatwierdzona instalacja Ubuntu używa portu 7178, a historyczny Debian używa portu 7278. Przy lokalnych testach połączenie huba z MariaDB jest opcjonalne. [ADCS TLS](ADCS_TLS.md) · [Obsługa etapu IV](STAGE_IV_DEDICATED_SERVICE.md) · [Baza danych](DATABASE.md) · [Konfiguracja](CONFIGURATION.md)

Aby użyć pliku, skopiuj [przykład](../../config/dc24h.ini.example), dostosuj ścieżki i wykonaj `./build/dc24h --config config/dc24h.ini --check-config`, a następnie uruchom z tym samym `--config`. Lokalne INI są ignorowane przez Git.

Instalowany szablon HTTPS, ścieżki certyfikatów, dostęp lokalny i jawna aktywacja Apache: [APACHE2_HTTPS.md](APACHE2_HTTPS.md). Przykład odwrotnego proxy jest instalowany obok niego: [APACHE2_PROXY.md](APACHE2_PROXY.md). Oba zawsze trafiają do `etc/dc24h`; CMake nie aktywuje certyfikatu, witryny ani usługi.


### Nadawca SMTP i aktualizacje WWW

Adres e-mail Ownera służy wyłącznie do odbioru kodów. Jeżeli pole nadawcy jest puste, instalator WWW używa loginu SMTP (musi być adresem e-mail). Dla loginu niebędącego adresem e-mail podaj osobny, autoryzowany adres nadawcy. Instalator wysyła wiadomość testową do nadawcy przed aktywacją nowej lub zmienionej konfiguracji; odrzucenie SMTP przerywa operację. Podczas aktualizacji zachowującej konta wybierz zachowanie SMTP albo zmianę i test konfiguracji, bez zmiany hasła i e-maila Ownera. Starsze wersje mogą nie obsługiwać tej opcji. Błędy wysyłki WebAdmina są raportowane w `journalctl -u dc24h.eu.service` jako bezpieczny status procesu (bez hasła i treści odpowiedzi SMTP).

### Prywatny dziennik huba w JSONL

Instalator zapisuje diagnostykę TCP, TLS, ADC i aktywności huba do `<HUB_HOME>/logs/connections.jsonl` (np. `/var/lib/dc24h.eu/dc24h.eu/logs/connections.jsonl`). Każdy wiersz to osobny obiekt JSON. Katalog ma tryb `0700`, a plik `0600`. Zapis działa niezależnie od poziomu zwykłego logu. [Pola, zdarzenia i limity dziennika](LOGGING.md#prywatny-dziennik-huba-jsonl)

```sh
sudo tail -F /var/lib/dc24h.eu/dc24h.eu/logs/connections.jsonl
```

Aby aktywować zapis w istniejącej instalacji, wykonaj standardową aktualizację instalatorem, który przygotuje katalog i uprawnienia `ReadWritePaths` usługi systemd. W uruchomieniach ręcznych można wskazać prywatny plik przez zmienną `DC24H_CONNECTION_LOG`.
