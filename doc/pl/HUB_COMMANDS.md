# Polecenia huba i Web API

Wpisuj polecenia w głównym czacie klienta ADC lub ADCS. Polecenia `!` możesz też wysyłać bezpośrednio do bota w prywatnej wiadomości. Bot odrzuca pozostałe wiadomości skierowane do niego. Bot z rangą Owner i domyślnym nickiem `dc24h.eu` wysyła odpowiedzi na polecenia `!` w prywatnej wiadomości do osoby, która je wpisała. `!help` pokazuje polecenia dostępne dla Twojej roli. `!help webadmin` pokazuje składnię, a `!help +ban` opisuje polecenie moderacji.

## Polecenia

| Polecenie | Działanie i dostęp | Odpowiednik w Web API |
| --- | --- | --- |
| `!help [polecenie]` | Spis poleceń lub pomoc dla jednej komendy. Dostępne dla każdego. | Pomoc działa na czacie huba. |
| `!hubinfo` | Nazwa, opis, temat, wersja, czas pracy, liczba użytkowników i łączna wielkość deklarowanych udziałów. Dostępne dla każdego. | `GET /stage4/v1/hub/status` udostępnia profil i metryki huba. |
| `!sysinfo` | System, jądro, architektura, liczba procesorów logicznych, RAM, czas pracy systemu i pamięć procesu. Tylko Owner. | `GET /stage4/v1/hub/status` udostępnia metryki procesu huba. Dane systemu są dostępne przez polecenie na czacie. |
| `!webadmin get config` lub `!webadmin` | Bieżące wartości ustawień WebAdmin dostępnych do edycji. Tylko Owner. | `GET /stage4/v1/hub/status`, operacje `hublist.status` `certificates.status` i `session.idle.get` oraz `GET /stage4/v1/tls/renewal`. |
| `!webadmin get <klucz>` | Odczyt pojedynczego ustawienia. Tylko Owner. | Te same odczyty co dla `!webadmin get config`. |
| `!webadmin set <klucz> [wartość]` | Zapis ustawienia. Pominięcie wartości czyści opcjonalne pole. Tylko Owner. | Operacje `hub.name.set`, `hub.profile.set`, `hublist.set`, `certificates.set` i `session.idle.set` oraz `POST /stage4/v1/tls/renewal`. |
| `!reload` | Wczytanie ustawień działających na żywo z zapisanej konfiguracji. Tylko Owner. | Przeładowanie z pliku wykonuje się z czatu huba. WebAdmin zapisuje ustawienia profilu i hublisty bezpośrednio przez API. |
| `!restart` | Zatrzymanie i ponowne uruchomienie instancji huba z zapisanej konfiguracji. Rozłącza sesje ADC i ADCS. Tylko Owner. | Starsza instalacja z jednostką `dc24h.service` ma `POST /api/v1/management/hub/restart` w API obsługowym. W zintegrowanej instalacji polecenie działa na czacie huba. |
| `!banlist` | Wszystkie zapisane bany, także wygasłe i cofnięte. Wymaga uprawnienia `users.ban`. Długa lista przychodzi w kolejnych prywatnych wiadomościach. | Operacja `bans.list` z `state=all`. |
| `+kick <nick> [powód]` | Rozłączenie użytkownika. Wymaga uprawnienia `users.kick` i niższej roli celu. | Operacja `kick.live` wskazuje sesję i instancję z `GET /stage4/v1/hub/users`. |
| `+mute <nick> [public\|private\|all]` | Wyciszenie na czas sesji. Wymaga `users.mute` i niższej roli celu. Domyślnie `all`. | `GET /stage4/v1/hub/users` odczytuje stan. Wyciszenie zmienia się na czacie. |
| `+unmute <nick> [public\|private\|all]` | Cofnięcie wyciszenia. Obowiązują zasady `+mute`. | `GET /stage4/v1/hub/users` odczytuje stan. Cofnięcie wykonuje się na czacie. |
| `+ban <cel> [powód]` | Ban stały. Wymaga uprawnień moderacji banów. | Operacja `bans.create` z `expiry` równym `permanent`. |
| `+tempban <cel> <sekundy> [powód]` | Ban czasowy od 1 do 31536000 sekund. Obowiązują zasady `+ban`. | Operacja `bans.create` z `expiry` w formacie `duration:<sekundy>`. |
| `+unban <id-bana>` | Cofnięcie bana po ID. Wymaga uprawnień moderacji banów. | Operacja `bans.revoke` przyjmuje `id` i `revision` z `bans.list`. |

Cel `+ban` i `+tempban` może być nickiem, `account:<id>`, `cid:<CID>` lub `ip:<adres>`. Web API przyjmuje typ celu `account`, `cid` albo `ip` i jego wartość w `subject`. Obowiązują reguły hierarchii i uprawnień moderatorów. [Bany na żywo](LIVE_BANS.md)

Owner ustawia `bot.nickname` i `bot.description` przez `!webadmin set` lub w **Ustawienia → Profil huba**. Nick musi mieć od 1 do 64 bajtów UTF-8 i nie może zawierać spacji. Opis może mieć do 256 bajtów i może zostać pusty. Jeśli nowy nick jest zajęty, bot przejmuje go po zwolnieniu przez bieżącego użytkownika.

## Język huba

`!webadmin set język pl` przełącza komunikaty huba na polski, a `!webadmin set język us` na amerykański angielski. `!webadmin get język` pokazuje aktualny kod. `!webadmin set język us pl` zmienia język na `pl`, jeżeli bieżący kod to `us`. W panelu to samo ustawienie znajdziesz w **Ustawienia → Profil huba → Język huba**. Zmiana działa od razu i zapisuje się w profilu huba.

Instalator umieszcza pakiety `us` i `pl` w `<HUB_HOME>/hub/language`, zwykle w `/var/lib/dc24h.eu/<nazwa-huba>/hub/language`. `HUB_HOME` ustala położenie katalogu domowego huba. Opcja `language_directory` w sekcji `[hub]` pliku INI może wskazywać inny katalog pakietów. Aby dodać tłumaczenie, skopiuj plik `messages.tsv` z katalogu `languages/<kod>` w repozytorium do `language/<kod>` i odśwież listę języków w panelu. Kod składa się z dwóch małych liter ASCII. Dla brakujących wpisów hub używa tekstu angielskiego. [Format pliku](../../languages/pl/README.md)

## Powitania według rangi

W **WebAdmin → Ustawienia → Profil huba → Powitania według rangi** właściciel lub administrator może wybrać rangę i zapisać jeden wiersz tekstu o długości do 1024 bajtów UTF-8. Wszyscy użytkownicy tej rangi otrzymają tę samą treść przy następnym logowaniu. Wyczyszczenie pola przywraca ogólne powitanie huba.

Hub zapisuje tekst pod kluczem `welcome.<ranga>` w pliku wskazanym przez `[hub] profile_file`. Po ręcznej edycji pliku wczytaj go poleceniem `!reload` przed zapisaniem kolejnych zmian w panelu. Ustawienie czatu `welcome_enabled=off` wyłącza powitanie ogólne i powitania poszczególnych rang.

## Dane po zalogowaniu

Owner włącza prywatną wiadomość poleceniem `!webadmin set hub.send_user_info 1` i wyłącza ją poleceniem `!webadmin set hub.send_user_info 0`. Opcja jest domyślnie wyłączona, a zmiana obowiązuje od następnego logowania. Ten sam przełącznik jest dostępny w **WebAdmin → Ustawienia → Profil huba**. [Web API](API.md)

Bot wysyła użytkownikowi jego nick, IP, kraj, miasto, uzgodnioną wersję TLS połączenia z hubem i deklarowaną przez klienta obsługę TLS oraz NAT traversal. Kraj i miasto pochodzą z baz GeoLite2 w **Ustawienia → MaxMindDB**. Jeśli bazy nie zawierają odpowiedniego wpisu, bot wskazuje brak danych w języku huba.

## Limity udziału

`users.min_share` i `users.max_share` określają globalne granice. Dla każdej rangi można ustawić dodatkowe granice z sufiksem `.guest`, `.registered`, `.vip`, `.moderator`, `.operator`, `.administrator` lub `.owner`. Hub stosuje wyższe minimum i niższe aktywne maksimum. Wartość `0` wyłącza daną granicę. Wolno podać liczbę bajtów lub liczbę z jednostką IEC, np. `10GiB`.

```text
!webadmin get config
!webadmin set users.min_share 1GiB
!webadmin set users.max_share 250GiB
!webadmin set users.max_share.guest 20GiB
!webadmin set users.max_share.administrator 200GiB
```

Hub sprawdza deklarowany udział przy logowaniu i przy zmianie udziału przez klienta. Limity można też ustawić w **WebAdmin → Ustawienia → Profil huba → Limity udziału**. [Web API](API.md)

## Limity liczby użytkowników

`users.max_users` ustawia wspólny limit huba od 1 do 65535. Klucze `users.max_users_0`–`users.max_users_6` dotyczą kolejno rang Guest, Registered, VIP, Moderator, Operator, Administrator i Owner. Wartość `0` wyłącza dodatkowy limit danej rangi. Każda ranga nadal podlega wspólnemu limitowi użytkowników oraz limitom sesji i połączeń.

```text
!webadmin set users.max_users 100
!webadmin set users.max_users_0 25
!webadmin set users.max_users_5 10
!webadmin set users.max_users_0 default
```

`default` usuwa nadpisanie danego klucza z profilu, więc hub wraca do wartości z konfiguracji uruchomienia. Zmiany obowiązują przy kolejnych logowaniach. `!webadmin get config` pokazuje wybrane wartości ustawień. **WebAdmin → Ustawienia → Profil huba → Limity liczby użytkowników** umożliwia ich zmianę i pokazuje faktyczną pojemność z ostatniego odczytu. [Web API](API.md)

## Konta Pinger

W **WebAdmin → Konta** wybierz przy zmianie rangi **Pinger (-1)**. Klucz roli w API to `pinger`. Nadanie lub odebranie roli Pinger wyłącza konto i usuwa dotychczasowe poświadczenie ADC. Aktywuj konto przed zapisaniem hasła ADC.

Zapisz odrębne hasło ADC za pomocą konfiguracji serwisowej. Oba pliki haseł muszą należeć do użytkownika uruchamiającego polecenie i mieć tryb `0600`. Hub wczyta poświadczenie przy następnym odświeżeniu kont.

```bash
dc24h-owner --config maintenance.ini --hub-enroll-pinger PingerTest \
  --adc-key-file "$HUB_HOME/hub/state/adc.key" \
  --password-file pinger-account.password \
  --adc-password-file pinger-adc.password
```

Po potwierdzeniu hasła hub wysyła skonfigurowane pola Hublist w `IINF` i zamyka połączenie po dostarczeniu odpowiedzi. Pinger może odebrać dane także przy pełnej liście użytkowników. Obowiązują limity połączeń, logowania i częstotliwości żądań.

## Numerowane pozycje rejestracji

Owner może użyć `!hublist` lub `!hublist list`, żeby zobaczyć pozycje do ustawionego limitu. Limit zmienia się przez `!hublist set max_entries <liczba>` lub w **Ustawienia → Katalogi hubów**. Domyślna wartość to 5, a zakres to od 1 do 50. Przed obniżeniem limitu usuń zajęte pozycje o wyższych numerach.

Dodaj pozycję po numerze albo podaj `address` lub `port`, żeby ustawić jedno pole. Usuń całą pozycję po numerze albo podaj pole i jego zapisaną wartość, żeby wyczyścić tylko to pole.

```text
!hublist set max_entries 12
!hublist add 1
!hublist add 1 address hublist.dc24h.eu
!hublist add 1 port 2501
!hublist del 1 address hublist.dc24h.eu
!hublist del 1 port 2501
!hublist del 1
!hublist set max_entries 7
!help hublist.network=
!help api hublist.website=
!help api hublist.max_entries=
```

Hub korzysta z pozycji, gdy ma ona adres i port, a rejestracja jest włączona. Sama nazwa hosta oznacza ADC. Jeśli katalog wymaga innego protokołu, podaj w adresie `adcs://`, `http://` albo `https://`, a port ustaw osobno. Po usunięciu pozycji pozostałe wpisy zachowują swoje numery.

`!help api` wyświetla przeznaczenie każdego ustawienia WebAdmin. Opis pojedynczego klucza otwiera `!help api <klucz>` lub `!help <klucz>`. Można skopiować klucz z końcowym znakiem `=` z `!webadmin get config`.

Klucz `hublist.targets` zwraca kompletne adresy rejestracji. Zapis całej listy przez ten klucz przypisuje adresy do kolejnych pozycji od 1. `hublist.address` to publiczny adres własnego huba, a `hublist.published` wybiera pola opcjonalne wysyłane do katalogów.

## Przeładowanie i restart

`!reload` wczytuje profil huba, limity udziału i liczby użytkowników, ustawienia hublisty, powitanie i MOTD, politykę czatu (`max_text_bytes`, `public_enabled`, `private_enabled`, `actions_enabled`) oraz `network.idle_timeout`. Zmiany powitania i MOTD zobaczą nowo logujący się użytkownicy. Hub waliduje pliki przed zastosowaniem zmian, a przy błędzie zachowuje działające ustawienia.

`!restart` stosuje również ustawienia startowe, takie jak porty nasłuchu, limity sesji oraz ścieżki plików profilu i hublisty. Hub sprawdza zapisaną konfigurację przed rozłączeniem sesji. Jeśli nowa instancja nie może wystartować, hub podejmuje próbę uruchomienia z poprzednimi ustawieniami. Panel i usługa kont pozostają uruchomione. Restart ma wpis `hub.restart` w audycie.

Zastosowanie źródła certyfikatu ADCS wybranego w WebAdmin wymaga restartu jednostki `dc24h.eu.service`, która wczytuje pliki zarządzane przez systemd.

## Wywołania Web API

Podane nazwy operacji są wartościami pola JSON `operation` w `POST /stage4/v1/admin`. Mutacje wymagają sesji WebAdmin, CSRF i odpowiednich uprawnień. Dla `POST /stage4/v1/tls/renewal` wyślij wartość logiczną `enabled` w aktywnej sesji Ownera. [Ustawienia `!webadmin`](STAGE_IV_DEDICATED_SERVICE.md#zmiana-ustawień-webadmin-z-huba) · [Starsze API obsługowe](SERVICE_OPERATIONS.md)
