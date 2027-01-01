# Obsługa WebAdmin, etap IV

Build 27 łączy hub, API kont, most i WebAdmin w `dc24h.eu.service`.
Użyj wspólnego instalatora i sprawdź start poleceniem `systemctl status dc24h.eu.service`.
[Instalacja](INSTALLATION.md) · [Aktualizacja](SERVER_UPGRADE.md)

## Windows Server, build 94

Opcjonalne usługi etapu IV korzystają z Node.js 24 LTS w `%ProgramFiles%\nodejs` oraz pakietu Windows z obsługą bazy danych. Użyj zgodnych wersji huba `dc24h`, natywnej usługi kont `dc24h-stage4` i bramy `dc24h-webadmin`.

Etap IV obsługuje logowanie z kodem e-mail, rejestrację z weryfikacją skrzynki, zmianę i odzyskiwanie hasła, sesje oraz administrację kontami, banami i audytem. Osobny token odczytu huba udostępnia jego stan, gotowość, listę użytkowników i metadane GeoLite2. [Prywatny zdalny WebAdmin na Windows](REMOTE_GATEWAY.md) używa osobnej usługi dostępnej lokalnie do logowania hasłem i TOTP lub passkey.

### Przygotowanie bazy i pierwszego konta Owner

W oknie serwisowym zatrzymaj hub i usługi etapu IV zapisujące do bazy. Poleceniem `dc24h.exe --migrate --config <konfiguracja-huba>` wykonaj migracje huba z pakietu do wersji 14. Inicjalizator etapu IV dla Windows weryfikuje historię tych migracji, wykonuje migracje WebAdmin 1–11 i nadaje minimalne uprawnienia dwóm lokalnym kontom SQL.

Zapisz w prywatnym pliku NTFS dane JSON w UTF-8 z polami `database`, `port` i obiektami `admin`, `authority` oraz `gateway`. Każdy obiekt zawiera `user` oraz `password`. Konto `admin` potrzebuje lokalnych uprawnień MariaDB do wykonania migracji, tworzenia kont i nadawania uprawnień. Zachowaj to konto w bazie, ponieważ procedury rejestracyjne wykonują się z jego uprawnieniami jako `SQL SECURITY DEFINER`. Dla każdej roli użyj osobnego konta i hasła. Nazwa konta bramy składa się z małych liter i kończy na `_production`. Hasła usługowe wymagają co najmniej 20 znaków. Ogranicz dostęp do pliku do operatora z podwyższonymi uprawnieniami, SYSTEM i Administratorów. Uruchom inicjalizator w PowerShell 7.4 lub nowszym, używając potoku między natywnym czytnikiem pliku a Node. [Strumienie bajtów w PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pipelines#using-native-commands-in-the-pipeline)

```powershell
& "$env:ProgramFiles\dc24h\bin\dc24h-account-admin.exe" --read-gateway-config C:\Private\stage4-sql.json |
  & "$env:ProgramFiles\nodejs\node.exe" "$env:ProgramFiles\dc24h\webadmin\windows-stage4-database.mjs"
```

W wyniku sprawdź pola `native_schema: 15`, `webadmin_schema: 11` i `sql_grants: "PASS"`. Użyj danych `authority` dla natywnej usługi kont, a danych `gateway` dla pliku JSON bramy.

Aby użyć osobnego konta SQL huba z minimalnymi uprawnieniami, dodaj obiekt `hub` z polami `user` i `password` i wskaż to konto w konfiguracji zainstalowanego huba. Inicjalizator nadaje mu dostęp w wybranym schemacie do tożsamości ADC, weryfikacji adresów e-mail i sesji oraz tabel moderacji i audytu. Jeśli istniejące konto ma szersze uprawnienia, użyj innej dedykowanej nazwy.

Aby utworzyć pierwsze konto Owner WebAdmin, przygotuj serwisowy plik INI wskazujący tę samą bazę, z wyłączonym uwierzytelnianiem huba i API. Użyj konta SQL uprawnionego do tej operacji. Hasło Ownera i adres jego skrzynki zapisz w osobnych plikach NTFS dostępnych wyłącznie dla operatora z podwyższonymi uprawnieniami, SYSTEM i Administratorów. Hasło wymaga co najmniej 15 znaków i może mieć najwyżej 1024 bajty UTF-8. Lokalne narzędzie odczyta obie wartości z plików. Przy ponownym wdrożeniu użyj istniejącego konta Owner.

```powershell
& "$env:ProgramFiles\dc24h\bin\dc24h-owner.exe" --config C:\Private\owner-maintenance.ini `
  --stage4-bootstrap WebAdminOwner --password-file C:\Private\webadmin-owner.password `
  --email-file C:\Private\webadmin-owner.email --confirm-stopped
```

Nowe konto Owner aktywuje się przy pierwszym udanym logowaniu z kodem e-mail. Jeśli narzędzie zwróci kod 3, sprawdź stan bazy przed ponowieniem operacji.

### Rejestracja i uruchomienie usług

1. Przygotuj na lokalnym woluminie NTFS prywatny plik JSON bramy na podstawie [przykładu dla Windows](../../packaging/windows/stage4-runtime.example.json). Wygeneruj oddzielną losową wartość `key` o długości 32 bajtów i skonfiguruj dedykowane konto MariaDB. Przygotuj dla usługi kont osobny plik INI z sekcją `[database]` i ustawieniami `enabled=on`, `host=127.0.0.1`, `port`, `name` i `user`. Skonfiguruj w hubie i obu usługach etapu IV ten sam schemat i port MariaDB oraz trzy odrębne konta SQL. Ogranicz dostęp do tych plików wejściowych i pliku hasła SQL usługi kont do administratorów.
2. Uruchom z podwyższonymi uprawnieniami skrypt PowerShell `maintenance\install-stage4.ps1 -RuntimeJson <JSON> -MaintenanceIni <INI> -DatabasePasswordFile <PLIK>` z pakietu. Dodaj `-EnableHubMonitoring`, aby przygotować token odczytu stanu huba i używać go po następnym restarcie huba. Skrypt tworzy dwie zatrzymane usługi, zapisuje ich konfigurację, przypisuje dedykowane tożsamości i nadaje uprawnienia NTFS. Uzupełnia ścieżkę tokenu kont, SID usługi kont i opcjonalną ścieżkę tokenu odczytu.
3. W `smtp` wpisz host i port wysyłki dostawcy. Tryb `starttls` wymaga STARTTLS, a `implicit-tls` nawiązuje TLS przy łączeniu. Brama sprawdza certyfikat SMTP i wysyła z adresu `mailFrom`. W `tls` wpisz dedykowany certyfikat i klucz serwera bramy, zaufany urząd wystawiający certyfikat klienta proxy i odcisk SHA-256 certyfikatu proxy w formacie wielkich par szesnastkowych rozdzielonych dwukropkami.
4. Skonfiguruj odwrotne proxy, aby udostępniało `%ProgramFiles%\dc24h\webadmin\stage4` pod publicznym adresem HTTPS z pola `origin`. Przekazuj wyłącznie dokładne ścieżki API etapu IV przez wzajemny TLS do `https://127.0.0.1:4278`. Proxy weryfikuje tożsamość certyfikatu bramy oraz jego dedykowany urząd. Dostęp do klucza klienta proxy mają tylko usługa proxy i administratorzy. Ustaw `Host: 127.0.0.1:4278`, nadpisz `X-DC24H-Stage4-IP` rzeczywistym adresem klienta, zachowaj `Origin` i usuń nagłówki przekazywania oraz prywatnego uwierzytelniania z żądania klienta. W Apache skieruj `ProxyPassMatch` do adresu HTTPS bramy i ustaw `SSLProxyEngine On`, `SSLProxyVerify require`, `SSLProxyCheckPeerName On`, `SSLProxyCACertificateFile` oraz `SSLProxyMachineCertificateFile`. Zastosuj [reguły ścieżek i nagłówków etapu IV](../../config/apache2-webadmin-public.conf.example) oraz [ustawienia TLS proxy Apache](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslproxyengine).
5. Po sprawdzeniu publicznego adresu ustaw `activation` na `OWNER_WEBADMIN_PUBLIC_ACTIVATION_GO` w pliku `%ProgramData%\dc24h-stage4-webadmin\stage4-runtime.json`, zachowując jego prywatne uprawnienia NTFS. Uruchom `dc24h-stage4`, a potem `dc24h-webadmin`. Sprawdź obie usługi poleceniem `Get-Service dc24h-stage4,dc24h-webadmin`, a następnie sprawdź żądanie HTTPS o token i logowanie kodem e-mail przez proxy. Instalator konfiguruje poniższe polecenie SCM bramy.

```text
"C:\Program Files\dc24h\bin\dc24h-webadmin-service.exe" --service "C:\Program Files\nodejs\node.exe" "C:\ProgramData\dc24h-stage4-webadmin\stage4-runtime.json"
```

Jeśli wdrożenie ma publiczny adres HTTP, jawnie ustaw `allowHttp` na `true` w pliku JSON bramy. Połączenie proxy z bramą nadal wymaga wzajemnego TLS. Dla użytkowników spoza zaufanej sieci używaj publicznego adresu HTTPS.

## Zmiana ustawień WebAdmin z huba

Zaloguj się do huba jako Owner i wpisz `!webadmin get config` na głównym czacie lub wyślij polecenie prywatnie do bota. Hub wyświetla bieżące wartości ustawień WebAdmin dostępnych do edycji w tej instalacji w formacie `klucz=wartość`, zaczynając od nazwy, opisu i tematu huba. Odpowiedź trafia tylko do Twojej sesji. Od builda 31 tę samą listę zwraca `!webadmin`. Użyj `!webadmin get <klucz>`, aby odczytać jedną wartość, i `!webadmin set <klucz> <wartość>`, aby ją zapisać.

| Ustawienie | Wartość |
| --- | --- |
| `hub.name`, `hub.description`, `hub.topic` | Tekst. `!webadmin set hub.topic` czyści temat. |
| `hublist.enabled`, `hublist.ping_enabled`, `hublist.register_on_startup` | `on` lub `off` |
| `hublist.registration_interval` | Sekundy. `!webadmin set hublist.registration_interval 3600` ustawia jedną godzinę. `0` wyłącza rejestrację okresową. |
| `hublist.address`, `hublist.website`, `hublist.network`, `hublist.owner` | Publiczne dane huba wysyłane do katalogów |
| `hublist.targets`, `hublist.published` | Adresy katalogów lub nazwy publikowanych pól rozdzielone spacjami. Pomiń wartość, aby wyczyścić listę. |
| `certificates.hub`, `certificates.webadmin` | `custom` dla przygotowanych plików lub `letsencrypt /etc/letsencrypt/live/<nazwa>` |
| `tls.renewal` | `on` lub `off` |
| `webadmin.session_idle_timeout` | Czas bezczynności do wylogowania z WebAdmin i jego API. Zakres od 1 do 86400 sekund, domyślnie 1800. |

API huba i polecenie korzystają z tych samych zapisanych ustawień profilu i hublisty. Do wyboru certyfikatów, zmiany odnawiania TLS i ustawienia limitu sesji polecenie używa prywatnego API usługi kont. Zmiana źródła certyfikatu ADCS zaczyna działać po restarcie `dc24h.eu.service`, a zmiana źródła certyfikatu HTTPS WebAdmin po przeładowaniu Apache.

## Instalacja baz GeoLite2

### Automatyczne aktualizacje

1. Zaloguj się jako właściciel i otwórz **Ustawienia → MaxMindDB**. Wpisz identyfikator konta i klucz licencyjny MaxMind, a potem wybierz **Zapisz i aktualizuj**. [Aktualizacje baz MaxMind](https://dev.maxmind.com/geoip/updating-databases/)
2. WebAdmin sprawdza aktualizacje od razu, a później co 6 godzin. Przycisk **Aktualizuj teraz** uruchamia sprawdzenie na żądanie. Panel pokazuje ostatni wynik i termin kolejnego sprawdzenia.
3. **Wyłącz i usuń klucz** wyłącza automatyczne aktualizacje. Zainstalowane bazy pozostają dostępne do ręcznej aktualizacji.

Hub przechowuje klucz w prywatnym pliku `maxminddb/automatic.json` z uprawnieniami `0600`. Kopia huba z tym plikiem zawiera klucz. Aktualizator łączy się przez HTTPS z `download.maxmind.com` i udokumentowanym serwerem pobierania MaxMind. Przed pobraniem sprawdza daty wydań, a po walidacji podmienia cały komplet. [Serwery pobierania MaxMind](https://dev.maxmind.com/geoip/updating-databases/#directly-downloading-databases)

### Ręczna instalacja

1. Pobierz z konta MaxMind binarne archiwa GZIP baz GeoLite2 ASN, City i Country. Przykładowe pliki to `GeoLite2-ASN_20261205.tar.gz`, `GeoLite2-City_20261204.tar.gz` i `GeoLite2-Country_20261204.tar.gz`. [Pobieranie baz MaxMind](https://dev.maxmind.com/geoip/updating-databases/)
2. Zaloguj się jako właściciel i otwórz **Ustawienia → MaxMindDB**. Wskaż po jednym archiwum dla każdej edycji i wybierz **Zainstaluj bazy**. Łączny limit przesyłania to 128 MiB.
3. Sprawdź datę kompilacji i rozmiar każdej zainstalowanej bazy. Administrator może przeglądać zainstalowany komplet.

WebAdmin sprawdza wszystkie trzy edycje MMDB przed wymianą bieżącego kompletu. Pliki dla obsługiwanego huba są dostępne w `<HUB_HOME>/hub/state/maxminddb/current/` lub w `/var/lib/dc24h-stage3/maxminddb/current/` przy starszej lokalizacji. Natywny most weryfikuje archiwa za pomocą libarchive i zlib, a pliki MMDB za pomocą libmaxminddb.

Instalator zachowuje istniejący vhost Apache. Przy jego aktualizacji zastosuj definicje `<Proxy>` i reguły `ProxyPassMatch` z szablonu, zachowując ich kolejność. Ustawiają limit oczekiwania 185 sekund dla instalacji i 25 sekund dla ustawień automatycznych aktualizacji. Dla bramy Windows w adresach zaplecza stosuj HTTPS i opisane wyżej ustawienia mTLS. [Szablon vhostu Apache](../../config/apache2-webadmin-public.conf.example)

## Starsza instalacja z osobnymi usługami

Poniższa procedura dotyczy osobnych jednostek dostarczanych do builda 26.

Na hoście z jednostkami Twilight lub instalacją o nowych nazwach najpierw wykonaj [procedurę migracji i wycofania](REBRAND_MIGRATION.md).

Zatwierdzony adres Ubuntu to `https://server-747585786.dc24h.eu:7178`.
Historyczny adres Debiana to `https://server-747585786.dc24h.eu:7278`.
W całej procedurze używaj portu zatwierdzonego dla danej instalacji. Apache
obsługuje TLS i przekazuje wybrane żądania do Node na `127.0.0.1:4278`.
Hub gościnny etapu III działa na ADCS TCP 1512.

Node działa jako `dc24h-webadmin` i używa dedykowanego konta MariaDB. Proces
C++ obsługuje istniejące tabele kont i weryfikatorów. Rejestracyjne `prepare`
zwraca weryfikator scrypt na tym prywatnym gnieździe i wymazuje zakodowane kopie
weryfikatora po zbudowaniu odpowiedzi JSON. Uruchamia wyłącznie
prywatne API uniksowe, dzięki czemu Stage III może nadal obsługiwać ADCS.
Most korzysta z UID huba i sprawdza dokładny UID WebAdmin przez
`SO_PEERCRED`. Gniazdo i token C++ są prywatne dla tego UID. Panel obejmuje
rejestrację, logowanie, zmianę hasła i zarządzanie sesjami. Zespół administracji
widzi również stan usługi kont.

## Instalacja lub aktualizacja zatwierdzonej wersji

**Migracja schematu 4 (prefiksy tabel):** tabele etapu IV noszą teraz nazwy
`dc24h_emails`, `dc24h_challenges`, `dc24h_registrations`, `dc24h_attempts`,
`dc24h_sessions`, `dc24h_audit` i `dc24h_recovery`. Osobny rejestr migracji
WebAdmin to `dc24h_webadmin_schema_migrations`, ponieważ serwer używa już
`dc24h_schema_migrations`. Inicjalizator zmienia nazwy jednym atomowym
poleceniem MariaDB, zachowuje rekordy i klucze obce, aktualizuje procedury
rejestracji/Ownera oraz uprawnienia kont SQL. Trzy historyczne migracje i ich
sumy kontrolne pozostają bez zmian. Przed uruchomieniem nowego inicjalizatora
zatrzymaj wszystkie procesy zapisujące do SQL etapu IV i wykonaj zgodną kopię.
Stara wersja usług etapu IV nie może działać na nowych nazwach tabel; wycofanie
wymaga przywrócenia zgodnej kopii SQL i prywatnego stanu sprzed aktualizacji.

Użyj zweryfikowanej dystrybucji Node 24 LTS w `/opt/node24-release`. Przed
aktualizacją wykonaj opisaną niżej zgodną kopię, zapisz stan włączenia witryn
i jednostek, a w zatwierdzonym oknie serwisowym zatrzymaj bramę, most i usługę
uwierzytelniania Stage IV. Zachowaj istniejącą witrynę Apache. Wykonaj
instalację w konsoli dostawcy, jako root.

```sh
apt-get update
apt-get install cmake g++ libssl-dev libcurl4-openssl-dev libmaxminddb-dev libarchive-dev zlib1g-dev libgcrypt20-dev libutf8proc-dev libmariadb-dev \
  nlohmann-json3-dev mariadb-server mariadb-client msmtp apache2 ca-certificates
cmake -S . -B build-stage4 -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build build-stage4 --parallel "$(nproc)" --target dc24h dc24h-owner dc24h-account-admin dc24h-service dc24h-install \
  dc24h-stage4-vps-preflight dc24h-tls-renewal dc24h-tls-certbot-deploy-hook
public_port=7178 # Dla zatwierdzonego historycznego Debiana wybierz 7278.
./build-stage4/dc24h-install-support stage4-install --source . /opt/node24-release build-stage4 "$public_port"
```

Przed rozpakowaniem Node.js 24 LTS do `/opt/node24-release` sprawdź sumę
archiwum z podpisanym `SHASUMS256.txt` dystrybucji Node.js. Instalator sprawdza
`/etc/apache2/sites-available/dc24h-stage4-webadmin.conf`. Przy ponownej
instalacji zgodna witryna zachowuje treść, właściciela, uprawnienia i stan
włączenia. Rozbieżność w nasłuchu, VirtualHost, HTTPS, Host lub Origin
przerywa operację. Zmiana zatwierdzonej witryny wymaga jawnej decyzji operatora,
kopii i sprawdzenia `apache2ctl configtest`. Nowy plik powstaje po pomyślnym
zakończeniu pozostałych kroków instalacji. Włączenie Apache, zapora oraz
istniejący certyfikat lub zestaw TLS podlegają odrębnej obsłudze. Konto
`dc24h-stage3` i działający hub powinny już istnieć na VPS.

## Konfiguracja i inicjalizacja

Jeśli plik jeszcze nie istnieje, utwórz go z szablonu jako root:

```sh
install -d -o root -g root -m 0700 /etc/dc24h
test -e /etc/dc24h/stage4-webadmin-bootstrap.env ||
  install -o root -g root -m 0600 config/stage4-webadmin-bootstrap.env.example \
    /etc/dc24h/stage4-webadmin-bootstrap.env
editor /etc/dc24h/stage4-webadmin-bootstrap.env
```

Ustaw `WEBADMIN_PUBLIC_PORT` na jawnie wybrane `7178` lub `7278`, tak samo
jak podczas instalacji. Zachowaj `WEBADMIN_HOST=server-747585786.dc24h.eu`
i `WEBADMIN_HTTPS=true`. Ustaw `STAGE4_ENVIRONMENT=production`. Wpisz `dc24h_stage4_production`
zarówno w `MARIADB_DATABASE`, jak i `MARIADB_APPROVED_DATABASE`.
Nazwa dedykowanego użytkownika SQL musi kończyć się na `_production`.
MariaDB ma pozostać lokalna, z połączeniem przez gniazdo uniksowe.
Przy typowym ustawieniu Debiana pozostaw `MARIADB_ROOT_PASSWORD` puste,
aby uruchomić inicjalizację przez unix_socket jako root. Wpisz hasło
początkowe Ownera WebAdmin (minimum 15 znaków; podczas instalacji interaktywnej Owner WebAdmin i Owner huba mają dwa osobne loginy i osobne hasła), osobne hasło użytkownika
SQL oraz dane serwera SMTP. Ustaw STARTTLS na 587 lub ustaw
`SMTP_STARTTLS=false` dla bezpośredniego TLS na porcie dostawcy.
Szyfrowanie i weryfikacja certyfikatu są obowiązkowe. Nadawca to
`admin@dc24h.eu`. Wartości są literalne, po pierwszym znaku równości.

```sh
/usr/local/sbin/dc24h-stage4-init
```

Inicjalizacja sprawdza zgodność witryny Apache z wybranym Origin przed
zapisem stanu lub użyciem MariaDB. Zatwierdza nazwę bazy, stosuje migracje C++ i wersjonowane
migracje etapu IV, sprawdza schemat oraz uprawnienia i zapisuje weryfikator
hasła obliczony przez C++. Istniejące konto Administrator bez powiązania
Stage IV lub inny OWNER wymaga ręcznej audytowanej migracji. Gdy bootstrap
właściciela traci potwierdzenie COMMIT, inicjalizator zgłasza
`Owner bootstrap outcome unknown; inspect storage before retrying` i nie
uruchamia drugiego bootstrapu. Przed ponowieniem sprawdź wiersz właściciela.
Ponowna inicjalizacja tej samej bazy zachowuje konto i weryfikator. Po udanej
inicjalizacji wyczyść pola `ADMIN_INITIAL_PASSWORD` i
`MARIADB_ROOT_PASSWORD` w pliku. Usunięcie pliku albo edycja nie usuwa
wcześniejszej zawartości z dysku, migawek, kopii i historii edytora.
Inicjalizacja produkcyjna zapisuje zgodny `DC24H_STAGE4_ORIGIN` w
`/etc/dc24h/stage4-activation.env`. Starsze nadpisania jednostek muszą
pozostać zgodne z tą wartością przy aktualizacji i wycofaniu.
Usługi korzystają z osobnych plików runtime. Pliki testowe zapisują się
pod `/etc/dc24h/stage4-test`. Usługa produkcyjna odrzuca bazę testową.

## Uruchomienie, SMTP i HTTPS

```sh
origin="https://server-747585786.dc24h.eu:$public_port"
grep -Fx "DC24H_STAGE4_ORIGIN=$origin" /etc/dc24h/stage4-activation.env
systemctl start dc24h-stage4-webadmin.service
systemctl status dc24h-stage4-{auth,bridge,webadmin}.service --no-pager
journalctl -u dc24h-stage4-webadmin.service --no-pager -n 30
ss -ltn "( sport = :4278 or sport = :$public_port or sport = :1512 or sport = :1511 or sport = :3306 )"
```

Próba rzeczywistej wysyłki, z konta usługi, przed otwarciem portu:

```sh
printf 'From: admin@dc24h.eu\nTo: admin@dc24h.eu\nSubject: Stage IV SMTP probe\n\nDelivery check.\n' |
  runuser -u dc24h-webadmin -- /usr/bin/msmtp --file=/var/lib/dc24h-stage4/.msmtprc -t
```

Kod wyjścia zero potwierdza przyjęcie przez dostawcę SMTP. Sprawdź dostarczenie
wiadomości osobno w skrzynce `admin@dc24h.eu`.

Sprawdź DNS, certyfikat Let's Encrypt i inne aplikacje HTTPS na danej nazwie
hosta. Zweryfikuj ścieżki certyfikatu i klucza w zatwierdzonym vhoście.
Jeśli działa procedura odnawiania TLS, zachowaj ścieżki wspólnego zestawu.
Starsza witryna wymaga przeglądu i aktualizacji listy dozwolonych tras Apache
przed udostępnieniem funkcji odnawiania w WebAdminie. [Konfiguracja odnawiania TLS](TLS_AUTO_RENEWAL.md)
Przeglądarka wysyła ciasteczka dla tego hosta także na inne porty HTTPS.
Sprawdź, czy te aplikacje pomijają ciasteczka w logach i nie przekazują ich
do innych usług.

```sh
a2enmod ssl headers rewrite proxy proxy_http
a2ensite dc24h-stage4-webadmin
apache2ctl configtest && systemctl reload apache2
systemctl enable dc24h-stage4-webadmin.service
```

W zaporze dostawcy używaj wyłącznie zatwierdzonego portu. Z zewnątrz sprawdź
`curl --fail --silent --show-error "$origin/"`
oraz połączenie ADCS z weryfikacją certyfikatu. Porty 4278 i 3306 pozostają
lokalne. Port 1511 pozostaje zamknięty.

Zaloguj się jako `Owner` hasłem początkowym. Po sprawdzeniu hasła
pierwszy kod ośmiocyfrowy trafi na `admin@dc24h.eu`. Wpisz kod w formularzu,
aby aktywować konto. Każde następne logowanie wymaga nowego kodu.
Nowy użytkownik wybiera **Załóż konto**, podaje nazwę, hasło i e-mail oraz
potwierdza kod. Otrzymuje rolę `registered` i loguje się później osobno,
z hasłem i nowym kodem. Kod wygasa po pięciu minutach lub pięciu próbach.
Rejestrację można ponowić po wygaśnięciu oczekującego zgłoszenia,
z uwzględnieniem limitu prób. Zmiana hasła unieważnia otwarte sesje. Gdy zapis hasła traci potwierdzenie
COMMIT, publiczna zmiana i reset zwracają `outcome_unknown`. Strona prosi
o sprawdzenie, czy nowe hasło działa, zanim użytkownik spróbuje ponownie,
i ta odpowiedź nie mówi, czy konto istnieje. Gdy wysłanie kodu logowania,
weryfikacja kodu e-mail, potwierdzenie rejestracji, wylogowanie albo unieważnienie
sesji traci potwierdzenie COMMIT, publiczna odpowiedź też jest `outcome_unknown`.
Strona prosi o sprawdzenie stanu konta przed ponowieniem i nie przedstawia tego
wyniku jako odmowy. Tę samą nieznaną odpowiedź stosuje się, gdy usługa kont C++
zwróci `outcome_unknown` albo nie odpowie po wysłaniu zapisu hasła. Awaria bazy
przed COMMIT, w tym odmowa połączenia, wycofany błąd instrukcji albo wyczerpana
pula połączeń, daje `unavailable`. Strona informuje wtedy o chwilowej
niedostępności usługi i nie opisuje wyniku jako odmowy ani nieznanego zapisu.

Na ekranie logowania wybierz **Nie pamiętasz hasła?** i podaj login.
WebAdmin wysyła link przez skonfigurowane SMTP na zweryfikowany adres e-mail
aktywnego konta. Link jest jednorazowy i wygasa po 15 minutach. Po ustawieniu
nowego hasła zaloguj się nim i potwierdź logowanie świeżym kodem e-mail.
Reset usuwa zapisane poświadczenie ADC tego konta. Aby ponownie logować się
do huba z użyciem tego poświadczenia, zarejestruj je na nowo. Działający hub
zachowuje poprzednie poświadczenie ADC do restartu, zgodnie z ADC_AUTHENTICATION.md.

```sh
systemctl restart dc24h-stage4-webadmin.service
systemctl status dc24h-stage4-{auth,bridge,webadmin}.service --no-pager
```

## Kopia, odzyskiwanie i wycofanie

W zaszyfrowanej kopii przechowuj bazę wraz z procedurami, prywatne pliki
runtime etapu IV i odpowiadające im pliki wersji, Apache i systemd. Zapisz
port, zgodny plik aktywacji, stan włączenia witryny oraz dodatki do jednostek.

```sh
umask 077
backup="/root/stage4-production-$(date -u +%Y%m%dT%H%M%SZ).sql"
mariadb-dump --protocol=socket --single-transaction --routines \
  --databases dc24h_stage4_production >"$backup"
```

Przećwicz odtworzenie na osobnym serwerze MariaDB. Operator przywracania
potwierdza tożsamość i zgłoszenie niezależnym kanałem, a decyzję zapisuje
w chronionym dzienniku. Po utracie skrzynki konto pozostaje zawieszone
do odzyskania skrzynki lub przeprowadzenia audytowanego przekazania własności
przez narzędzie C++. Nie oznaczaj e-maila jako zweryfikowanego ręczną zmianą
bazy. Po odtworzeniu zgodnej kopii i sprawdzeniu migracji, przed otwarciem
dostępu, usuń wpisy z `dc24h_sessions` i `dc24h_challenges`. To wyczyści
również oczekujące rejestracje.

Wycofanie etapu IV:

```sh
a2dissite dc24h-stage4-webadmin
apache2ctl configtest && systemctl reload apache2
systemctl disable --now dc24h-stage4-webadmin.service
systemctl stop dc24h-stage4-bridge.service dc24h-stage4-auth.service
systemctl is-active dc24h-stage3-adcs.service
```

Przy wycofaniu z kopii odtwórz poprzedni zgodny zestaw binariów Stage IV,
witryny Apache, pliku aktywacji i jednostek. Sprawdź porty `Listen` i
`VirtualHost`, reguły Host i Origin oraz zgodny Origin w Node. Uruchom
`apache2ctl configtest` przed przywróceniem zapisanego stanu włączenia.
Sprawdź HTTPS, logowanie hasłem i OTP, role, wylogowanie i ADCS. Odtwarzaj
bazę tylko w razie potrzeby na podstawie odrębnej decyzji uwzględniającej
nowsze rejestracje. Zachowaj działający hub ADCS i certyfikat Let's Encrypt.

## Odbiór

Workflow testowy uruchamia `stage4_test_install` na jednorazowym
runnerze, żeby sprawdzić zachowanie witryny, ponowną instalację, awarię i
wycofanie. Test `stage4_test_database 7178` z osobną bazą sprawdza inicjalizację konta, migracje,
C++ i MariaDB, transakcje, rejestrację, kody, symulowane awarie SMTP, restart
bazy oraz kopię i odtwarzanie w środowisku jednorazowym. CI obejmuje
GitHub-hosted Ubuntu 22.04, 24.04 i 26.04 dla dokładnego SHA badanego kodu.
Aktywacja produkcyjna wymaga odrębnej decyzji właściciela.
OWNER zgłosił 27 listopada 2026 udane logowanie Administratora kodem e-mail
i zmianę hasła. Oddzielnie udokumentuj SHA rzeczywiście wdrożonego kodu,
stan usług, doręczenie poczty oraz niezależne testy TLS, odmów dostępu,
uprawnień, sesji, odtworzenia i rollbacku. Po zmianach dokumentacji powstaje
nowy SHA wymagający osobnej weryfikacji CI. Zielone CI i potwierdzenie
operatora nie są `OWNER STAGE IV ACCEPTANCE` ani `OWNER MERGE GO`.


Sesja publicznego WebAdmin wygasa domyślnie po 30 minutach bezczynności. Owner i Administrator mogą zmienić limit w **Moje konto i sesje**. Aktywność w przeglądarce odnawia sesję, a brama WebAdmin i API C++ sprawdzają termin zapisany w MariaDB. Po zalogowaniu hasłem i kodem e-mail uprawnione operacje korzystają z aktywnej sesji.
