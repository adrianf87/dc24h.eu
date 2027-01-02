# Polecenia huba i Web API

Wpisuj polecenia w głównym czacie klienta ADC lub ADCS. Polecenia `!` możesz też wysyłać bezpośrednio do bota w prywatnej wiadomości. Bot odrzuca pozostałe wiadomości skierowane do niego. Bot z rangą Owner i domyślnym nickiem `dc24h.eu` wysyła odpowiedzi na polecenia `!` w prywatnej wiadomości do osoby, która je wpisała. `!help` pokazuje polecenia dostępne dla Twojej roli. `!help webadmin` pokazuje składnię, a `!help +ban` opisuje polecenie moderacji.

## Polecenia

| Polecenie | Działanie i dostęp | Odpowiednik w Web API |
| --- | --- | --- |
| `!help [polecenie]` | Spis poleceń lub pomoc dla jednej komendy. Dostępne dla każdego. | Pomoc działa na czacie huba. |
| `!hubinfo` | Nazwa, opis, temat, wersja, czas pracy, liczba użytkowników i łączna wielkość deklarowanych udziałów. Dostępne dla każdego. | `GET /stage4/v1/hub/status` udostępnia profil i metryki huba. |
| `!hubinfo motd` | Pokazuje aktualną wiadomość dnia w prywatnej odpowiedzi. Dostępne dla każdego. | Polecenie działa na czacie huba. |
| `!hubinfo limits` | Pokazuje Twoją rolę, zadeklarowany udział oraz obowiązujące limity udostępniania w bajtach. Dostępne dla każdego. | Polecenie działa na czacie huba. |
| `!hubinfo session` | Pokazuje dane Twojej sesji, w tym protokół, wersję TLS, czas połączenia, klienta oraz zadeklarowane pliki i sloty transferu. Dostępne dla każdego. | Polecenie działa na czacie huba. |
| `!hubinfo network` | Pokazuje w prywatnej odpowiedzi adres TCP widziany przez hub, rodzinę IP, transport ADC/ADCS, tryb TCP klienta, zadeklarowany port UDP i trasę wyników dostępną na podstawie zaakceptowanego INF. Osiągalność portu pozostaje niezweryfikowana. | Polecenie działa na czacie huba. |
| `!hubinfo chat` | Pokazuje, czy Twoja sesja może wysyłać wiadomości publiczne i prywatne, czy hub zezwala na wiadomości typu `/me` oraz jaki jest limit rozmiaru wiadomości. Dostępne dla każdego. | Polecenie działa na czacie huba. |
| `!hubinfo capacity` | Pokazuje zajęte miejsca na hubie i dla Twojej roli oraz liczbę wolnych miejsc wynikającą z limitu sesji, limitu huba i limitu roli. Dostępne dla każdego. | Polecenie działa na czacie huba. |
| `!hubinfo peaks` | Pokazuje obecną i rekordową liczbę użytkowników online oraz wielkość deklarowanego udziału, a także bieżącą liczbę plików. Rekordy są liczone od uruchomienia instancji. Dostępne dla każdego. | Polecenie działa na czacie huba. |
| `!hubinfo notices` | Pokazuje ustawienie opcjonalnych ogłoszeń dla własnej sesji. Dostępne dla każdego. | Polecenie działa na czacie huba. |
| `!hubinfo notices list` | Pokazuje opcjonalne ogłoszenia dostępne dla Twojej roli i ich bieżący stan. Dostępne dla każdego. | Polecenie działa na czacie huba. |
| `!hubinfo notices on\|off [komenda]` | Włącza lub wyłącza wszystkie opcjonalne ogłoszenia albo pojedyncze ogłoszenie w bieżącej sesji. Dostępne dla każdego. | Polecenie działa na czacie huba. |
| `!hubinfo notices snooze <minuty>` | Wycisza opcjonalne ogłoszenia na czas od 1 do 1440 minut w bieżącej sesji. | Polecenie działa na czacie huba. |
| `!hubinfo notices preview <komenda>` | Pokazuje prywatny podgląd opcjonalnego ogłoszenia dostępnego dla Twojej roli. | Polecenie działa na czacie huba. |
| `!hubinfo notices reset` | Włącza w bieżącej sesji wszystkie opcjonalne ogłoszenia i usuwa wyciszenia pojedynczych reguł. | Polecenie działa na czacie huba. |
| `!hubinfo display [plain\|standard]` | Pokazuje lub zmienia format komunikatów huba dla bieżącej sesji. | Polecenie działa na czacie huba. |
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

Opcjonalne ogłoszenia są włączone przy każdym logowaniu. Wyłączenie ich dla całej sesji ma pierwszeństwo przed ustawieniami poszczególnych ogłoszeń. Wyciszenie na czas zachowuje ustawienia pojedynczych ogłoszeń. Polecenie `!hubinfo notices on` może zakończyć wyciszenie przed czasem. Podgląd korzysta z Twojej sesji i wariantu krajowego także dla wyciszonych ogłoszeń.

`!hubinfo display plain` usuwa obramowanie z kompletnych bloków ASCII `+---+` z pionowymi kreskami oraz z prostokątów Unicode `┌───┐` z co najmniej trzema kreskami w poziomie. Działa dla `!hubinfo motd`, reguł wiadomości i podglądu opcjonalnych ogłoszeń. Zachowuje treść i kolejność wierszy. Każde logowanie rozpoczyna się w trybie `standard`.

Cel `+ban` i `+tempban` może być nickiem, `account:<id>`, `cid:<CID>` lub `ip:<adres>`. Web API przyjmuje typ celu `account`, `cid` albo `ip` i jego wartość w `subject`. Obowiązują reguły hierarchii i uprawnień moderatorów. [Bany na żywo](LIVE_BANS.md)

Owner ustawia `bot.nickname` i `bot.description` przez `!webadmin set` lub w **Ustawienia → Profil huba**. Nick musi mieć od 1 do 64 bajtów UTF-8 i nie może zawierać spacji. Opis może mieć do 256 bajtów i może zostać pusty. Jeśli nowy nick jest zajęty, bot przejmuje go po zwolnieniu przez bieżącego użytkownika.

## Język huba

`!webadmin set język pl` przełącza komunikaty huba na polski, a `!webadmin set język us` na amerykański angielski. `!webadmin get język` pokazuje aktualny kod. `!webadmin set język us pl` zmienia język na `pl`, jeżeli bieżący kod to `us`. W panelu to samo ustawienie znajdziesz w **Ustawienia → Profil huba → Język huba**. Zmiana działa od razu i zapisuje się w profilu huba.

Instalator umieszcza pakiety `us` i `pl` w `<HUB_HOME>/hub/language`, zwykle w `/var/lib/dc24h.eu/<nazwa-huba>/hub/language`. `HUB_HOME` ustala położenie katalogu domowego huba. Opcja `language_directory` w sekcji `[hub]` pliku INI może wskazywać inny katalog pakietów. Aby dodać tłumaczenie, skopiuj plik `messages.tsv` z katalogu `languages/<kod>` w repozytorium do `language/<kod>` i odśwież listę języków w panelu. Kod składa się z dwóch małych liter ASCII. Dla brakujących wpisów hub używa tekstu angielskiego. [Format pliku](../../languages/pl/README.md)

## Powitania według rangi

W **WebAdmin → Ustawienia → Profil huba → Powitania według rangi** właściciel lub administrator może wybrać rangę i zapisać jeden wiersz tekstu o długości do 1024 bajtów UTF-8. Wszyscy użytkownicy tej rangi otrzymają tę samą treść przy następnym logowaniu. Wyczyszczenie pola przywraca ogólne powitanie huba.

Hub zapisuje tekst pod kluczem `welcome.<ranga>` w pliku wskazanym przez `[hub] profile_file`. Po ręcznej edycji pliku wczytaj go poleceniem `!reload` przed zapisaniem kolejnych zmian w panelu. Ustawienie czatu `welcome_enabled=off` wyłącza powitanie ogólne i powitania poszczególnych rang.

## Reguły wiadomości huba

Otwórz **Ustawienia → Reguły wiadomości** w WebAdminie po zalogowaniu. Osoby z uprawnieniem do zarządzania konfiguracją mogą przeglądać, dodawać, zmieniać i usuwać reguły na hubie z edytowalnym profilem. Właściciel może używać poniższych komend na czacie. Zmiany zaczynają działać na bieżąco i zachowują się po restarcie.

| Komenda właściciela | Działanie |
| --- | --- |
| `!messages list` | Wyświetla komendy i notatki administratora |
| `!messages get +rules` | Wyświetla pełną definicję w formacie JSON |
| `!messages add <JSON>` | Tworzy definicję |
| `!messages set <JSON>` | Aktualizuje definicję przypisaną do komendy |
| `!messages delete +rules` | Usuwa definicję |
| `!messages copy +rules +draft` | Kopiuje zapisaną regułę pod nową nazwą i wstrzymuje kopię |
| `!messages pause +rules` | Wstrzymuje wywołania ręczne, zdarzenia i harmonogram tej reguły |
| `!messages resume +rules` | Wznawia działanie reguły |
| `!messages status [komenda]` | Pokazuje działanie reguł na uruchomionym hubie, następne wysłanie i liczniki |
| `!messages preview +rules [argumenty]` | Pokazuje Ownerowi prywatny podgląd reguły z podstawionymi zmiennymi |
| `!messages preview-timer +rules` | Pokazuje wiadomość z harmonogramu w jej kontekście bez wywołującego użytkownika |
| `!messages preview-topic +rules [temat]` | Pokazuje ogłoszenie dla podanego lub bieżącego tematu huba |
| `!messages preview-country +rules PL` | Pokazuje wariant ogłoszenia dla danego kraju z danymi huba |
| `!messages run-timer +rules` | Wysyła teraz wiadomość z harmonogramu i podaje liczbę wiadomości przekazanych do kolejki |
| `!messages check +rules` | Sprawdza zmienne w zapisanej treści, etykiecie nadawcy i wczytanych plikach |
| `!messages check-draft <JSON>` | Sprawdza definicję reguły i jej pliki przed zapisaniem |
| `!messages reload-source +rules` | Ponownie wczytuje pliki serwera dla jednej zapisanej reguły |
| `!messages help` | Wyświetla pomoc dotyczącą flag i zmiennych |

Podgląd ręczny używa danych sesji Ownera i przykładowych argumentów z polecenia. Podgląd zmiany tematu pozwala sprawdzić ogłoszenie przed zapisaniem nowego tematu. W regułach rozsyłanych do wielu użytkowników obowiązują te same zasady ukrywania danych co przy publikacji. Podglądy działają również dla reguł wstrzymanych. Bot odsyła wynik prywatnie.

Wstrzymanie zapisuje się w profilu i obowiązuje także po restarcie. Polecenia wstrzymanych reguł znikają z listy `!help`. Po wznowieniu pierwsza zaplanowana wiadomość czeka jeden pełny interwał. W WebAdminie można wstrzymać lub wznowić zapisaną regułę, a nową utworzyć od razu jako wstrzymaną.

Formularz nowej reguły zawiera szablony regulaminu na żądanie, statystyk huba co godzinę i ogłoszenia o zmianie tematu. Wybrany szablon wypełnia wstrzymany szkic, który można edytować i sprawdzić przed zapisaniem.

Przycisk **Pobierz zapisaną regułę** zapisuje pojedynczą regułę w pliku JSON. W formularzu nowej reguły opcja **Wczytaj regułę z JSON** tworzy wstrzymany szkic i wybiera wolną nazwę komendy. Jeśli reguła korzysta z plików `.txt`, umieść je w folderze `messages` docelowego huba.

Kopia przejmuje treść, rangi, harmonogram i ustawienia dostarczania zapisanej reguły. Kopia reguły plikowej korzysta z tej samej nazwy pliku. Nadaj jej nową nazwę komendy, sprawdź wynik w podglądzie, a potem wznów regułę.

`!messages check` i przycisk **Sprawdź zapisany szablon** w WebAdminie wskazują między innymi literówki w zmiennych, wyłączone podstawianie, zmienne pomijane w ogłoszeniach i brak pliku zapasowego. Uwagi dotyczące wariantów pliku zawierają kod kraju lub `XX` dla pliku zapasowego.

Przycisk **Sprawdź szkic** w WebAdminie lub polecenie `!messages check-draft` na czacie pozwalają przejrzeć niezapisaną treść, etykietę nadawcy i pliki na serwerze. Wynik w WebAdminie wymienia dostępne kody krajów i wariant zapasowy `XX`. **Pokaż podgląd szkicu** podstawia bieżące dane huba i pokazuje użyty wariant pliku. Operacje na szkicu odczytują pliki z dysku. Sprawdzenie zapisanej reguły dotyczy wersji już wczytanych przez hub.

Po zmianie plików na serwerze użyj przycisku **Wczytaj ponownie pliki serwera** lub polecenia `!messages reload-source`, aby odświeżyć wybraną regułę. Hub podmienia treść po pomyślnym sprawdzeniu nowych plików. Pliki kopii reguły można przeładować oddzielnie.

Wyniki `!messages status` dotyczą bieżącej instancji. Licznik wykonań obejmuje próby przygotowania wiadomości. Licznik wiadomości przekazanych do kolejki zlicza osobno każdego odbiorcę, dla którego hub przyjął wiadomość do wysłania. Podanie nazwy reguły pokazuje też dostępność jej źródła, czas od ostatniego wykonania i pozostały czas przerwy między ogłoszeniami. Dla ogłoszenia raport podaje bieżącą liczbę odbiorców spełniających ustawienia dostawy oraz liczbę sesji, które je wyciszyły.

W sekcji **Stan i podgląd wiadomości** dla zapisanej reguły w WebAdminie można odczytać bieżący harmonogram, liczniki wysyłek, liczbę odbiorców i ostatnie wykonanie. Ostatnie wykonanie pokazuje zbiorcze liczby pominiętych odbiorców według przyczyny. Obejmuje brak pliku, błąd przygotowania treści, ustawienia czatu i odrzucenie przez kolejkę. Podgląd podstawia dane huba do zapisanej reguły. Można wprowadzić własny temat oraz kod kraju dla reguł korzystających z wariantów plików.

`!messages run-timer` korzysta z aktywnego harmonogramu, zakresu rang, ustawień odbiorców i przerwy między ogłoszeniami. Jeśli hub przekaże wiadomość do kolejki co najmniej jednego odbiorcy, następny zaplanowany termin wypada po pełnym interwale.

Nazwa komendy zaczyna się od **+** lub **!** i zawiera od 1 do 31 liter ASCII, cyfr, podkreśleń lub łączników. Wielkość liter nie ma znaczenia. Najniższa i najwyższa ranga wyznaczają zakres zarówno dla wywołującego, jak i dla odbiorców. Komendy z harmonogramem mogą uruchamiać ręcznie operatorzy i wyższe rangi mieszczące się w tym zakresie. Komendę można również wysłać do bota w wiadomości prywatnej.

Aby połączyć opcje, dodaj wartości flag. Wartość **0** wysyła pojedynczą wiadomość na czat główny z pliku tekstowego na serwerze.

| Wartość | Działanie |
| --- | --- |
| 2 | Wysyła wiadomość prywatną od bota huba |
| 4 | Wysyła po zakończeniu logowania użytkownika |
| 8 | Wysyła po !help lub +help |
| 16 | Zapisuje tekst wiadomości bezpośrednio w definicji |
| 32 | Podstawia zmienne w treści |
| 64 | Wysyła do wszystkich obecnych użytkowników w zakresie rang |
| 128 | Wstrzymuje regułę do wznowienia |
| 256 | Pozwala użytkownikom wyciszyć ogłoszenie poleceniem `!hubinfo notices off`. Wymaga flagi 64 |
| 512 | Wysyła ogłoszenie po zmianie tematu huba. Wymaga flagi 64 |
| 1024 | Dobiera plik ogłoszenia do kraju każdego odbiorcy. Wymaga flagi 64 i `%[CC]` w nazwie pliku serwera |

Zmiana tematu używa nowej wartości `%[HUBTOPIC]` i kontekstu huba. Zmienne wywołującego pozostają w zapisanej postaci. Wybrany zakres rang określa odbiorców.

Podaj w polu **interval_seconds** wartość od 10 do 604800, aby rozsyłać wiadomość cyklicznie. Ustaw 0, aby wyłączyć harmonogram. Pierwsza wiadomość pojawia się po upływie ustawionego czasu od uruchomienia huba lub zmiany harmonogramu. Hub wznawia harmonogram po restarcie bez odtwarzania pominiętych wysyłek. Rozsyłanie uruchamiane ręcznie lub przez zdarzenie ma odstęp co najmniej 10 sekund dla danej reguły.

Zaznacz **Ogranicz zaplanowaną wysyłkę do godzin UTC** lub podaj w polu **schedule_window** zakres taki jak `08:00-22:00`. Domyślnie okno otwiera się codziennie. Aby wybrać konkretne dni rozpoczęcia, dopisz je po znaku `@`, na przykład `22:00-03:00@MO,TU,WE,TH,FR`. Okno nocne należy do dnia, w którym się zaczyna. Piątkowe okno trwa zatem do 03:00 w sobotę. Gdy termin przypada poza zakresem, hub czeka do godziny otwarcia, wysyła jedno ogłoszenie i wraca do ustawionego interwału. Początek zakresu jest wliczany, a koniec wykluczony. Ręczne wywołania i pozostałe zdarzenia mogą działać o każdej porze.

Poniższa komenda dodaje prywatną odpowiedź z nickiem wywołującego.

    !messages add {"command":"+rules","definition":"Witaj %[NICK]. Przeczytaj regulamin huba.","description":"Regulamin na żądanie","sender":"","minimum":"guest","maximum":"owner","flags":50,"interval_seconds":0}

Opcja **Plik tekstowy na serwerze** korzysta z pliku .txt w UTF-8 w folderze **messages** obok zapisanego profilu. Umieść tam publiczne treści i nadaj hubowi prawo odczytu. W definicji można podać samą nazwę pliku lub użyć prefiksu %[CFG]/ dla tego publicznego folderu. Przykładowa definicja **rules_%[CC].txt** może korzystać z plików **rules_PL.txt** i **rules_XX.txt**. Wariant XX zastępuje plik dla nieznanego kraju lub gdy brakuje pliku dla danego kraju. Hub wczytuje plik przy starcie, dodaniu lub edycji definicji oraz po `!reload`. Hub uruchomi się także wtedy, gdy brakuje pliku z wcześniej zapisanej reguły. Ręczne wywołanie tej reguły zwróci komunikat o braku pliku do chwili jego przywrócenia i ponownego wczytania. Hub obsługuje do 16 reguł. Wpisana treść i każdy plik mogą zawierać do 1024 bajtów UTF-8 po konwersji końców wierszy. WebAdmin może też wczytać treść lokalnego pliku bezpośrednio do edytora.

Przy fladze 32 nazwę zmiennej umieszcza się w składni **%[NAZWA]**. Nieznane nazwy pozostają w treści. Etykieta nadawcy może używać **%[NICK]** i **%[PAR1]** bez flagi 32. Etykieta pojawia się w treści, a nadawcą wiadomości prywatnych w protokole pozostaje bot huba.

| Dane | Dostępne zmienne |
| --- | --- |
| Wywołujący | NICK, CLASS, CLASSNAME, IP, HOST, CC, CN, CITY, TLS, CLI_TLS, CLI_NAT, MODE, SHARE, SHARE_EXACT |
| Hub | HUBNAME, HUBTOPIC, HUBDESC, USERS, MAX_USERS, FREE_USER_SLOTS, USERS_ACTIVE, USERS_PASSIVE, USERSPEAK, TOTAL_SHARE, TOTAL_FILES, SHAREPEAK, UPTIME, VERSION, VERSION_DATE |
| Wpisana komenda | PARALL to wszystkie argumenty, PAR1 to pierwszy argument, a END1 to pełna komenda |
| Data i czas UTC | DD, MM, YY, HH, mm, ss |

CLASS odpowiada numerowi rangi w hubie. HOST zwraca adres numeryczny znany hubowi. Kraj i miasto pochodzą z zainstalowanych baz GeoLite2. VERSION_DATE to data kompilacji. Harmonogram nie ma wywołującego, więc zmienne użytkownika i argumenty pozostają w pierwotnej postaci. Rozsyłanie wywołane logowaniem lub komendą pomija adres IP, lokalizację, wersję TLS połączenia i argumenty komendy.

Ogłoszenie z `rules_%[CC].txt` domyślnie używa `rules_XX.txt`. Włącz flagę 1024 lub zaznacz **Dobierz plik wiadomości do kraju odbiorcy**, aby sesje z kodem PL w GeoLite2 otrzymały `rules_PL.txt`. Gdy hub nie zna kraju lub brakuje pliku dla danego kraju, użyje `rules_XX.txt`. Bez wariantu XX ogłoszenie trafi tylko do odbiorców z pasującym plikiem. Dobór kraju wyznacza plik użyty do przygotowania treści. Obowiązują te same zasady podstawiania zmiennych i preferencje odbiorców co w pozostałych ogłoszeniach.

MAX_USERS to bieżący globalny limit użytkowników. FREE_USER_SLOTS to wolne miejsca po uwzględnieniu rezerwacji zidentyfikowanych sesji. TOTAL_FILES sumuje liczbę plików zadeklarowaną przez użytkowników online.

[Dokumentacja Verlihuba 2.0](https://github.com/verlihub/verlihub/wiki/Triggers) opisuje mechanizm wiadomości, który zainspirował te reguły. Flaga 1 jest zarezerwowana.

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

## Adresy zapasowe ADCS

Ustaw `[hub] failover_addresses` na maksymalnie pięć adresów `adcs://` oddzielonych przecinkiem, w kolejności prób. Hub odrzuca duplikaty oraz adres odpowiadający głównemu punktowi końcowemu z `[hublist.identity] address`. Można używać nazw DNS, adresów IPv4 oraz IPv6 w nawiasach kwadratowych. Hub publikuje listę jako `FO` w danych sesji. Klient obsługujący FO sam decyduje o kolejnych próbach połączenia. `!reload` rozsyła zmianę do połączonych użytkowników. Usunięcie listy wysyła puste pole `FO`. [ADC-EXT FO](https://adc.sourceforge.io/ADC-EXT.html#_fo_failover_hub_addresses)

## Przeładowanie i restart

`!reload` wczytuje profil huba, adresy zapasowe, limity udziału i liczby użytkowników, ustawienia hublisty, powitanie i MOTD, politykę czatu z odstępem dla gości oraz `network.idle_timeout`. Zmiany powitania i MOTD zobaczą nowo logujący się użytkownicy. Połączeni użytkownicy mogą odczytać zaktualizowaną wiadomość dnia przez `!hubinfo motd`. Hub waliduje pliki przed zastosowaniem zmian, a przy błędzie zachowuje działające ustawienia.

`!restart` stosuje również ustawienia startowe, takie jak porty nasłuchu, limity sesji oraz ścieżki plików profilu i hublisty. Hub sprawdza zapisaną konfigurację przed rozłączeniem sesji. Jeśli nowa instancja nie może wystartować, hub podejmuje próbę uruchomienia z poprzednimi ustawieniami. Panel i usługa kont pozostają uruchomione. Restart ma wpis `hub.restart` w audycie.

Zastosowanie źródła certyfikatu ADCS wybranego w WebAdmin wymaga restartu jednostki `dc24h.eu.service`, która wczytuje pliki zarządzane przez systemd.

## Wywołania Web API

Podane nazwy operacji są wartościami pola JSON `operation` w `POST /stage4/v1/admin`. Mutacje wymagają sesji WebAdmin, CSRF i odpowiednich uprawnień. Dla `POST /stage4/v1/tls/renewal` wyślij wartość logiczną `enabled` w aktywnej sesji Ownera. [Ustawienia `!webadmin`](STAGE_IV_DEDICATED_SERVICE.md#zmiana-ustawień-webadmin-z-huba) · [Starsze API obsługowe](SERVICE_OPERATIONS.md)
