# Konfiguracja — alpha-0.1.11

**alpha-0.8.5 Ban Core:** [Trwałe blokady wejścia kont/CID/IP](BAN_CORE.md) dodają jawny schemat v8, dodawanie/cofanie z hasłem, egzekwowanie ze startu i wygaśnięcie. Admin Core ma dziesięć poleceń; users.ban/blocks.manage działają. Zastępuje wcześniejsze opisy v7/planowanych banów.

**alpha-0.8.1 Permissions:** [model siedmiu ról i uprawnień](PERMISSIONS.md) dodaje nazwane klucze, jawne rangi, ograniczone delegacje VIP, kick gości i transakcyjne zmiany roli. Jawna migracja v7 rozszerza role kont bez zmiany wcześniejszego SQL. Mute, bany, audyt i zapis konfiguracji mają definicje polityki; ich silniki pozostają planowane. Globalne limity obowiązują też Ownera.

**alpha-0.7.15 Configuration:** [startowe ustawienia bazy i logowania](DATABASE_AUTH_CONFIGURATION.md) dodają wspólne dziedziczenie timeoutów, zakresy także przy wyłączonym logowaniu, bezpieczny podgląd --show-configuration i stronę Konfiguracja EN/PL tylko do odczytu. Migawki nie zawierają poświadczeń ani prywatnych ścieżek; zmiany wymagają sprawdzenia i restartu. CI sprawdza cztery logiczne CPU na runner i używa nproc bez stałego limitu workerów. Nie czekamy na zdalne CI.

**alpha-0.7.14 WebAdmin Accounts:** [lokalne zarządzanie kontami](WEBADMIN_ACCOUNTS.md) dodaje stronicowanie metadanych, tworzenie wyłączonych kont, aktywację, wyłączenie/reset i zmianę hasła przez osobny program bez listenerów huba. Przed zapisem zatrzymaj hub; operacje chronią hasło administratora i rewizje. Schemat v6 i migawki uwierzytelniania pozostają. CI używa czterech workerów na polecenie; nie czekamy na jego zakończenie.

**alpha-0.7.13 Database Resilience:** [jawne odnowienie połączenia i niezależne limity czasu](DATABASE_RESILIENCE.md) dodają pojedynczą próbę reconnect w wątku właściciela, ponowną walidację pliku hasła oraz ochronę przed powtarzaniem SQL i zastąpieniem aktywnej transakcji. Schemat v6 i migawki uwierzytelniania pozostają. CI korzysta z runnerów GitHub-hosted Ubuntu 24.04; nie czekamy na jego zakończenie. Ten wpis zastępuje wcześniejsze opisy braku reconnect.

**alpha-0.7.12 Anti-Bruteforce:** [wspólne limity prób logowania](ANTI_BRUTEFORCE.md) dodają ograniczone pamięciowo budżety globalne/IP/konta, automatyczne odnawianie i ogólną odmowę dla ADC/ADCS oraz reconnect. Sukces nie zwraca prób; każda rola podlega limitom. Stan pozostaje w pamięci i nie zmienia kont w bazie.

**alpha-0.7.8:** [ADC Authentication](ADC_AUTHENTICATION.md) wdraża logowanie kont GPA/PAS, osobne hasło ADC szyfrowane AES-256-GCM i prywatny klucz poza bazą, zachowując scrypt. Wymagane są jawna migracja v6, aktywne konto i dokładna para nick/CID; domyślnie obowiązuje ADCS. Zmiany i blokady w katalogu startowym wymagają restartu. Publiczne przygotowanie kont, reset, rotacja i nadawanie ról pozostają kolejnymi etapami. Ten wpis zastępuje wcześniejsze opisy planowanego uwierzytelniania.

**Aktualny etap — alpha-0.7.2:** [Migracje bazy danych](DATABASE_MIGRATIONS.md) dodają uporządkowany kompilowany katalog SQL, dokładne sumy, odczyt `--database-status`, zachowanie v1 przy aktualizacji i trwały stan applying/applied przyszłych zmian po inicjalizacji. Migracje pozostają jawne; bez schematu aplikacji i automatycznego odtwarzania DDL.

**Etap dostarczony w alpha-0.7.1:** [Database Core](DATABASE_CORE.md) dodaje typowane parametry, ograniczone wyniki na własność, metadane zapisu i transakcje RAII właściciela wątku, z redakcją błędów, blokadą zatwierdzania po błędzie i zamykaniem połączenia bez odtwarzania zapisów. Zachowano lokalne poświadczenia/migracje i CI wyłącznie na Ubuntu.

**Etap dostarczony w alpha-0.6.13:** [Konfiguracja transferów](TRANSFER_CONFIGURATION.md) dodaje dokładną ograniczoną politykę startową `allowed_protocols`, wspólne egzekwowanie CTM/RCM w Core oraz efektywne limity/protokoły tylko do odczytu w zabezpieczonym API i dwujęzycznej stronie Połączenia. Domyślne wartości zachowują routing; zmiany wymagają restartu.

**Aktualny etap — alpha-0.6.11:** [Transfer Statistics](TRANSFER_STATISTICS.md) dodaje stałe zbiorcze liczniki wyników CTM/RCM, kolejek/błędów i raportów klientów, rozszerzenie zabezpieczonego API oraz dwujęzyczny monitoring Połączeń.

**Aktualny etap — alpha-0.6.10:** [Transfer Limits](TRANSFER_LIMITS.md) dodaje wspólne budżety liczby/bajtów CTM/RCM nadawcy i sumy żądań odbiorcy, ograniczone prywatne odmowy oraz monotoniczne odnowienie. Konfiguracja jest walidowana przy starcie; zachowano sprzątanie sesji i istniejące kontrole bezpieczeństwa.

**Bieżący etap — alpha-0.6.8:** [Connection Security](CONNECTION_SECURITY.md) dodaje startową politykę CTM/RCM/gości, zaufane nadania gotowych sesji i ponowną autoryzację przygotowania/wysyłki/echa. Wspólne kontrole IP i portu zachowują działanie zarządzanych profili. Testy natywne, mieszane ADC/ADCS i ncdc obejmują odmowy, podszywanie i dalszą komunikację.

**Bieżący etap — alpha-0.6.5:** [Protocol Negotiation](PROTOCOL_NEGOTIATION.md) dodaje do Transfer Core własne wartości protokołu i jawne rozróżnienie zwykłego ADC/1.0 oraz wymagającego TLS ADCS/1.0. Czysty wybór preferencji/możliwości nie obniża wymaganego TLS. CTM/RCM zachowują wybraną nazwę i zgodność rozszerzeń, a odpowiedzi błędów klientów zachowują tokeny. Rzeczywisty ncdc sprawdza TLS klientów z weryfikacją certyfikatu przez oba transporty huba; zachowano regresję pełnego terminala.

**Etap dostarczony w alpha-0.6.4:** [Connection Routing](CONNECTION_ROUTING.md) łączy przyjmowanie i dostarczanie D/E CTM oraz RCM we wspólnym routerze SID, jednym typie niezmiennego pakietu i jednej ścieżce ograniczonych kolejek. Odbiorcami są ustalone okresy życia gotowych sesji: D tylko cel, E cel i niezależne echo źródła. Token nie wybiera odbiorców; zachowano role, walidację, błędy i prywatność. Testy równoległych par używają tego samego tokenu bez mieszania odbiorców.

**Etap dostarczony w alpha-0.6.3:** [ADC RCM](ADC_RCM.md) dodaje własną walidację D/E żądań odwrotnych i routing celu/echa przez Transfer Core, z pasywnym źródłem/aktywnym celem dla rodziny, kontrolą życia/adresu i wspólnymi kolejkami. CTM/RCM współdzielą walidację pól. Rzeczywisty ncdc sprawdza RCM→CTM i handshake obu ról; bez rejestru tokenów oczekujących i obsługi danych plików.

**Etap dostarczony w alpha-0.6.2:** [ADC CTM](ADC_CTM.md) dodaje własną walidację D/E CTM i rzeczywisty routing celu/echa przez Transfer Core, z kontrolą aktywności TCP źródła, życia/adresu, wspólnymi ograniczonymi kolejkami i handshake rzeczywistego ncdc. Protokół/port/token/rozszerzenia zachowują sprawdzony zapis i prywatność. RCM i dane plików pozostają kolejnymi etapami.

**Etap dostarczony w alpha-0.6.1:** [Transfer Core](TRANSFER_CORE.md) dodaje niezależny silnik C++20 koordynacji połączeń: ograniczone własne żądania, role aktywne/pasywne IPv4/IPv6 i niezmienne plany jednej próby związane z sesjami, anulowaniem i ponownymi kontrolami. Wspólna klasyfikacja adresów Users zachowuje Search. Routing CTM/RCM i dane plików pozostają kolejnymi etapami.

**Etap dostarczony w alpha-0.5.13:** [Monitoring wyszukiwań WebAdmin](WEBADMIN_SEARCH.md) dodaje lokalne tempo zapytań/wyników/odmów/kolejek, ograniczony wykres i dostępną tabelę przedziałów. Pierwszy odczyt, przerwy, wykryte zerowanie i błędy rozpoczynają nowy pomiar; pauza/ręczne odświeżanie i lokalne czyszczenie zachowują liczniki łączne. API/ustawienia i izolacja sekretu pozostają.

**Etap dostarczony w alpha-0.5.12:** [Konfiguracja i statystyki wyszukiwania](SEARCH_CONFIGURATION.md) udostępnia 19 liczników SCH/RES huba, wskaźnik przechowywanych okien tokenów z leniwym sprzątaniem i 16 efektywnych ustawień startowych przez uwierzytelnione API tylko do odczytu oraz dwujęzyczną stronę Search WebAdmin. Zakolejkowanie jest odrębne od dostarczenia; UDP między klientami jest wyłączone. Bez treści/historii i API zapisu konfiguracji.

**Etap dostarczony w alpha-0.5.11:** [Search Security](SEARCH_SECURITY.md) dodaje limity liczby i bajtów zapytań oraz wysyłanych/odbieranych wyników na czas życia połączenia, ograniczone powiadomienia, politykę gości/globalną, zaufane uprawnienia sesji i konfigurowalne limity aktywnych wyszukiwań. Kontrola poprzedza routing/rejestrację tokenu. Opcjonalny wymagany token uzupełnia kontrolę właściciela/generacji; bezpośrednie UDP klientów jest poza kontrolą huba.

**Bieżący etap — alpha-0.4.12:** [Statystyki czatu WebAdmin](WEBADMIN_CHAT.md) dodają osobny widok Czat z dziewięcioma licznikami zbiorczymi, sekcjami wiadomości/kolejek, opisami US/PL, odświeżaniem, obsługą błędów/restartu i bezpiecznym eksportem.

**Etap dostarczony w alpha-0.4.11:** [Chat Logging](CHAT_LOGGING.md) dodaje opcjonalne logi wyników bez treści, z limitem tempa, oraz nasycane liczniki klienckiego B/D/E MSG w uwierzytelnionym API i WebAdmin US/PL. Przyjęcie do kolejki jest odróżnione od dostarczenia przez transport.

**Etap dostarczony w alpha-0.4.10:** [Chat Configuration](CHAT_CONFIGURATION.md) grupuje startowe ustawienia czatu i dodaje limit odkodowanego tekstu, niezależne przełączniki publicznego/prywatnego/akcji i opcjonalne własne powitanie. Domyślne wartości zachowują działanie; odwracalne odmowy nie omijają walidacji ani Anti-Flood.

**Etap dostarczony w alpha-0.4.9:** [Anti-Flood](ANTI_FLOOD.md) dodaje włączone budżety liczby i odkodowanych bajtów B/D/E dla połączenia, konfigurowane w `[chat]`. Nadmiarowe wiadomości są odrzucane przed rozsyłaniem z ograniczoną odwracalną diagnostyką; walidacja i ogólne limity pozostają.

**Etap dostarczony w alpha-0.3.12:** [Limits](LIMITS.md) dodaje konfigurowalne limity sesji/użytkowników wspólne dla ADC/ADCS, ograniczone limitem połączeń. SessionManager transakcyjnie sprawdza pojemność; LoginHub odrzuca pełny rejestr przed przygotowaniem powitania/listy przez ISTA 211 i własne IQUI. Rezerwacje closing liczą się aż do sprzątania. Starsze opisy zachowują zakres historyczny.

**Etap dostarczony w alpha-0.2.10:** [Bezpieczeństwo negocjacji](NEGOTIATION_SECURITY.md) dodaje limity oczekujących sesji, łączne budżety wejścia do gotowości i wspólne limity prób przed INF/Tiger. Opisy historyczne poniżej zachowują pierwotny zakres.

**Etap dostarczony w alpha-0.2.9:** [STA/QUI](ADC_STATUS.md) dodaje walidację semantyki statusów/rozłączeń, kontrolowany routing B/D/E/F, dokładniejsze błędy i ograniczone końcowe ISTA/własne IQUI. Opisy historyczne poniżej zachowują zachowanie pierwotnych wersji.

Kolejność ustawień: wartości domyślne, jeden jawny `--config PLIK`, następnie nadpisania CLI niezależnie od miejsca `--config`. Brak automatycznego wyszukiwania pliku, zmiennych środowiskowych, include, reload i konfiguracji zdalnej.

```sh
cp config/dc24h.ini.example config/dc24h.ini
./build/dc24h --config config/dc24h.ini --check-config
./build/dc24h --config config/dc24h.ini --max-connections 512 --language pl
```

## Format INI

Użyj UTF-8 z opcjonalnym BOM i końcami wierszy LF albo CRLF. Ostatni wiersz może zakończyć się bez znaku końca wiersza. Limit pliku to 65536 bajtów, a wiersza 4096 bajtów łącznie z ewentualnym CR. Wiersz `[chat] welcome_message` może mieć do 8192 bajtów, żeby pomieścić klucz, białe znaki i pełne 4096 bajtów wartości. Hub otwiera zwykły plik i odrzuca końcowe dowiązania symboliczne, FIFO oraz urządzenia. Parser odrzuca znaki sterujące poza tabulatorem i obsługiwanymi końcami wierszy, a także separatory wierszy i akapitów Unicode. Błędy składni wskazują numer wiersza i pomijają wartości.

W nazwach sekcji i kluczy liczy się wielkość liter. Parser pomija puste wiersze i wiersze komentarza zaczynające się od `#` lub `;`. Usuwa spacje i tabulatory wokół kluczy i wartości. Wewnątrz wartości spacje, `#`, `;`, cudzysłowy i ukośniki odwrotne są znakami dosłownymi. Nieznane sekcje i klucze powodują błąd. Powtórzenia są dopuszczalne tylko dla kluczy nasłuchu.

BOM jest dopuszczalny na początku pliku. Parser odrzuca każde dalsze U+FEFF i znaki U+202A–U+202E sterujące kierunkiem tekstu, także w komentarzach. Sekcje i klucze mają udokumentowane nazwy ASCII. Ścieżki i wartości techniczne odrzucają znaki formatujące poza ZWNJ i ZWJ (U+200C i U+200D). Komentarze, `welcome_message` i MOTD mogą zawierać te znaki łączące, spacje zerowej szerokości i izolatory kierunku tekstu. Powitanie i MOTD podlegają dotychczasowym limitom bajtów i wymaganiu NFC. Pola profilu huba mają własne, bardziej restrykcyjne walidatory.

| Sekcja | Klucz | Domyślnie | Znaczenie |
| --- | --- | --- | --- |
| `general` | `language` | `us` | Język `us` lub `pl` |
| `network` | `listen` | `127.0.0.1:1511` | IPv4:port / [IPv6]:port lub `none` |
| `network` | `adcs_listen` | Brak | Endpoint TLS lub `none` |
| `network` | `max_connections` | 1024 | Wspólny limit 1..65535 |
| `users` | `max_sessions` | 65535 | Limit sesji 1..65535; obowiązuje też max_connections |
| `users` | `max_users` | 65535 | Limit zarejestrowanych użytkowników 1..65535; obowiązują też limity sesji/połączeń |
| `network` | `idle_timeout` | 600 | 1..86400 sekund od ostatniego odczytu, a po zalogowaniu od ostatniego odczytu lub zapisu. `0` wyłącza rozłączanie zalogowanych klientów po bezczynności. |
| `tls` | `certificate` | Brak | Pełny łańcuch PEM |
| `tls` | `private_key` | Brak | Zgodny nieszyfrowany klucz PEM |
| `logging` | `level` | `info` | `info`, `warning`, `error`, `off` |
| `logging` | `connections` | `off` | `on` lub `off`; zdarzenia klientów INFO |
| `logging` | `file` | `stderr` | `stderr` lub ścieżka pliku append |

Pierwszy jawny nasłuch usuwa domyślny TCP. Samo `adcs_listen` włącza wyłącznie TLS. Kolejne wpisy tworzą listę danego transportu. `none` musi być jedynym wpisem. Łącznie można skonfigurować od 1 do 16 nasłuchów obu transportów. Walidacja odrzuca zduplikowane adresy oraz adres ogólny połączony z innym adresem z tej samej rodziny na tym samym stałym porcie. Osobne gniazda IPv4 i IPv6 mogą współdzielić numer portu. Wpisy z portem 0 otrzymują niezależne porty systemowe.

Podawaj adresy IPv4 w składni IPv4, ponieważ gniazda IPv6 obsługują wyłącznie IPv6.

Ścieżki INI są względne do katalogu otwartego pliku. Ścieżki CLI i zmiennych środowiskowych są względne do katalogu roboczego. Po uwzględnieniu katalogu bazowego ścieżki muszą być poprawnym UTF-8. Dotyczy to także `DC24H_CONNECTION_LOG`, `DC24H_WEBADMIN_AUTH_SOCKET` i `DC24H_WEBADMIN_AUTH_TOKEN_FILE`. Hub zachowuje zapis nazw i traktuje nazwy NFC i NFD jako odrębne. Przed aktualizacją ścieżki z niepoprawnymi sekwencjami bajtów wymagają zmiany nazwy lub wskazania prawidłowej ścieżki.

Hub korzysta z istniejących katalogów. Nasłuch ADCS wymaga certyfikatu i klucza. Aby wyłączyć ADCS, usuń te trzy ustawienia. Parser sprawdza składnię i zakres wartości w pliku. Hub sprawdza zależności między polami po nadpisaniach CLI, więc brakujący klucz TLS można podać w argumencie.

## CLI i sprawdzanie

- `--config PLIK` wybiera jeden plik.
- `--check-config` sprawdza ustawienia po nadpisaniach i wczytuje parę TLS, bez bind, startu Core i tworzenia/otwierania logu.
- `--listen ENDPOINT/none` i `--adcs-listen ENDPOINT/none` zastępują listę danego transportu przy pierwszym użyciu; kolejne dodają wpisy.
- `--tls-cert`, `--tls-key`, `--max-connections` i `--idle-timeout` nadpisują odpowiednie pola. `--idle-timeout 0` działa tak samo jak wartość `0` w INI.
- `--log-connections on/off` włącza/wyłącza zdarzenia połączeń przy INFO.
- `--log-level info/warning/error/off`, `--log-file ŚCIEŻKA/-` i `--language us/pl` nadpisują logowanie/język. `-` oznacza stderr.
- `--help` i `--version` wolno łączyć tylko z wyborem języka.

Nadpisanie listy zachowuje drugi jawnie skonfigurowany transport. Pierwszy jawny nasłuch usuwa domyślny, niejawny nasłuch TCP. Przy powtórzeniu opcji skalarnej CLI obowiązuje jej ostatnia wartość. Względną nazwę pliku zaczynającą się od `--` poprzedź `./`.

`--check-config` sprawdza kolizje ścieżek i wczytuje łańcuch TLS oraz pasujący klucz prywatny. Sprawdza ważność certyfikatu. Jeśli ustawiono `DC24H_TLS_RELOAD_HOSTNAME`, sprawdza też wpis DNS SAN i zaufanie do łańcucha. Podczas startu hub zajmuje porty i otwiera skonfigurowane logi.

Kod 0 oznacza poprawne sprawdzenie, wyświetlenie pomocy lub wersji albo zwykłe zakończenie pracy. Kod 2 oznacza błędne argumenty, błędną konfigurację lub nieudane sprawdzenie. Kod 1 oznacza awarię startu lub działania. Błędy fatalne trafiają na stderr przy każdym poziomie logowania. Komunikat podaje znaną, bezpieczną przyczynę albo ogólną informację o awarii. Opcja `--language` wybiera też język błędów argumentów. Przed odczytaniem języka z pliku obowiązuje domyślny US.

## Logowanie i ścieżki

`info` emituje INFO, WARN i ERROR. `warning` emituje WARN i ERROR. `error` emituje ERROR. Hub sprawdza i otwiera skonfigurowany plik tekstowy przy każdym poziomie, również `off`. Osobny wątek dopisuje rekordy UTC w formacie `YYYY-MM-DDTHH:MM:SSZ [INFO|WARN|ERROR] komunikat`. Nowy plik otrzymuje tryb `0600` także przy restrykcyjnym umask. Istniejący plik musi być zwykłym plikiem z jednym dowiązaniem, mieć tryb `0600` i należeć do efektywnego użytkownika. Katalogi logów powinny być pod kontrolą użytkownika usługi.

Używaj osobnych ścieżek dla logu tekstowego, prywatnego dziennika JSONL wskazanego przez `DC24H_CONNECTION_LOG` i obu kopii `.1`. Hub odrzuca kolizje z aktywnym INI, plikami edytora konfiguracji, profilem huba, ustawieniami hublisty, MOTD, gniazdami usług i plikami poświadczeń. Kontrola uwzględnia istniejące dowiązania twarde i symboliczne aliasy katalogów. Treść publicznego MOTD trzymaj w oddzielnym pliku.

Hub otwiera plik INI i logi względem deskryptorów katalogów. Sprawdza zgodność otwartego pliku z wpisem katalogowym. Przed otwarciem logu i rotacją porównuje urządzenie i i-węzeł z odczytanym INI i znanymi plikami chronionymi. Zarządzane ścieżki TLS nadal obsługują symlinki do odnawianych certyfikatów. Prawo zapisu do katalogów konfiguracji, certyfikatów i logów powinny mieć tylko zaufane konta usługi lub wdrożenia. Sprawdzenie nazwy i zmiana nazwy są oddzielnymi operacjami. Proces z prawem zapisu do katalogu nadal może podmienić wpis między nimi. Hub używa `openat`, `fstatat` i `renameat` w obsługiwanych dystrybucjach Linuksa i dopuszcza dowiązania symboliczne do katalogów nadrzędnych.

Zobacz [TLS](ADCS_TLS.md), [bezpieczeństwo](SECURITY.md) i [przykład INI](../../config/dc24h.ini.example).

Opis logowania zawiera nazwy zdarzeń, limity kolejek i zasady rotacji obu plików. [Logowanie](LOGGING.md)

## Security — alpha-0.1.7

Domyślne wartości obowiązują także bez sekcji security. Limity liczbowe są dodatnimi liczbami całkowitymi. Opcjonalny przełącznik IPv6 /48 przyjmuje `on` lub `off`. Składnia/zakres pliku muszą być poprawne przed CLI, a końcowe ustawienia sprawdza `security::validate`.

| Klucz INI w `[security]` | Nadpisanie CLI | Domyślnie | Zakres | Znaczenie |
| --- | --- | --- | --- | --- |
| `max_connections_per_ip` | `--max-per-ip` | 128 | 1..65535 | Aktywni klienci na IP |
| `max_accepts_per_minute` | `--accepts-per-minute` | 256 | 1..100000 | Odnawianie tokenów przyjęcia na IP w ciągu minuty |
| `max_frames_per_second` | `--frames-per-second` | 1024 | 1..100000 | Odnawianie tokenów ramek na połączenie w ciągu sekundy |
| `max_invalid_frames` | `--max-invalid-frames` | 512 | 1..65535 | Błędy/czas życia połączenia |
| `tls_handshake_timeout` | `--tls-handshake-timeout` | 10 | 1..3600 | Bezwzględny termin TLS, sekundy |
| `max_tls_handshakes` | Tylko INI | 128 | 1..65535 | Oczekujące negocjacje TLS we wszystkich nasłuchach |
| `max_tls_handshakes_per_ip` | Tylko INI | 16 | 1..65535 | Oczekujące negocjacje TLS z jednego adresu IP |
| `partial_frame_timeout` | `--partial-frame-timeout` | 10 | 1..3600 | Termin niedokończonej ramki, sekundy |
| `discard_timeout` | `--discard-timeout` | 5 | 1..3600 | Czas odrzucania za długiej ramki do LF, sekundy |

| Dodatkowe ustawienia INI | Wartości domyślne | Zakres | Zastosowanie |
| --- | --- | --- | --- |
| `accept_attempts_per_second`, `accept_attempt_burst` | 512, 128 | 1..100000 każde | Tempo i pojemność puli prób przyjęcia ADC i ADCS |
| `tls_starts_per_second`, `tls_start_burst` | 128, 32 | 1..100000 każde | Rozpoczynanie nowych sesji TLS |
| `accept_burst_per_ip`, `frame_burst` | Mniejsza z ustawionego tempa i odpowiednio 128 lub 1024 | 1..100000 każde | Pojemność puli przyjęć na IP i ramek na połączenie |
| `identity_burst_per_ip`, `identity_burst` | Mniejsza z ustawionego tempa i odpowiednio 64 lub 128 | 1..100000 każde | Pojemność puli początkowych INF na IP i na hub |
| `input_bytes_per_second`, `input_byte_burst` | 1048576, 262144 | Tempo 1..67108864, pojemność 16385..67108864 | Bajty w postaci jawnej na połączenie |
| `ip_input_bytes_per_second`, `ip_input_byte_burst` | 4194304, 1048576 | Tempo 1..67108864, pojemność 16385..67108864 | Bajty w postaci jawnej na adres IP |
| `parser_work_per_second`, `parser_work_burst` | 16777216, 1048576 | Tempo 1..67108864, pojemność 65600..67108864 | Szacowany koszt parsowania dla ADC i ADCS |
| `ipv6_64_max_connections`, `ipv6_64_max_pending` | 512, 128 | 1..65535 każde | Aktywne połączenia i oczekujące logowania dla /64 |
| `ipv6_64_admissions_per_minute`, `ipv6_64_admission_burst` | 1024, 256 | 1..100000 każde | Tempo i pojemność puli przyjęć dla /64 |
| `ipv6_48_enabled` | off | on, off | Dodatkowe limity /48 dla natywnego IPv6 |
| `ipv6_48_max_connections`, `ipv6_48_max_pending` | 2048, 192 | 1..65535 każde | Aktywne połączenia i oczekujące logowania dla włączonego /48 |
| `ipv6_48_admissions_per_minute`, `ipv6_48_admission_burst` | 4096, 512 | 1..100000 każde | Tempo i pojemność puli przyjęć dla włączonego /48 |

Porty współdzielą stan przyjęć IP. Limit ramek dla połączenia obejmuje keepalive i błędy dekodera. Próg błędów dotyczy całego życia połączenia. Termin częściowej ramki biegnie od pierwszego bajtu. Po przekroczeniu rozmiaru obowiązuje wcześniejszy z pierwotnego terminu i terminu odrzucania. Wynik dekodowania ukończonego w chwili upływu terminu lub później jest odrzucany. Kolejna ramka po LF uruchamia własny licznik.

Udany odczyt, w tym keepalive ADC, odświeża licznik bezczynności. Po zalogowaniu odświeża go również udany zapis danych. Przy `idle_timeout = 0` zalogowane sesje mogą bezterminowo zajmować miejsca, a połączenia przed zalogowaniem korzystają z domyślnego limitu 600 sekund. Terminy negocjacji TLS, logowania, niedokończonej ramki, wysyłania i zamykania obowiązują niezależnie. Opcja Linuksa `TCP_USER_TIMEOUT` ma wartość 120 sekund. [Bezpieczeństwo sieci](NETWORK_SECURITY.md) · [Procedura lokalna](CONFIGURATION_EDITOR.md)

## Database — alpha-0.1.8

Sekcja INI `[database]`: `enabled=off`, `socket=/run/mysqld/mysqld.sock`, `name=dc24h`, `user=dc24h`, `timeout=5`, opcjonalny `password_file` (wymagany po włączeniu), opcjonalne `host` i `port`. Domyślny transport to lokalne gniazdo Unix. TCP jest używane, gdy `socket` jest pusty i ustawiono `host`; `port` domyślnie wynosi 3306. `--check-database` łączy i wykonuje ping; `--migrate-database` jawnie stosuje/sprawdza metadane migracji. Te operacje i `--check-config` wzajemnie się wykluczają. Dry-run nie odczytuje hasła i nie łączy z MariaDB. Log nie może wskazywać hasła ani jego aliasów. Zakresy, wymagania pliku i kody zakończenia: [DATABASE.md](DATABASE.md).

## Lokalne API — alpha-0.1.9

Opcje wyłącznie INI `[api]`: `enabled=off`, brak domyślnych `socket`/`token_file`, `max_connections=16` (1..128), `request_timeout=2` sekundy (1..30). Włączenie wymaga obu ścieżek; względne są rozwiązywane względem INI. Brak wartości tokena, zdalnych adresów i nadpisań CLI. `--check-config` sprawdza składnię/kolizje, ale nie czyta tokena, nie bada prywatnego katalogu wykonawczego i nie binduje; operacje utrzymania bazy nie uruchamiają API. Zwykły start wymaga prywatnego katalogu właściciela i prywatnego pliku tokena 64-hex. Kolizje logu/gniazda z konfiguracją/sekretami są odrzucane. Szczegóły: [API.md](API.md).

## Konfiguracja deweloperska WebAdmin

Frontend jest niezależny od INI: serwerowe `DC24H_API_SOCKET`/`DC24H_API_TOKEN_FILE` ustawiają opcjonalny lokalny adapter Vite tego samego UID; ścieżki absolutne, token poza WebAdmin. Brak nowego ustawienia wykonawczego C++. Statyczny build nie zawiera adaptera/tokena. Zobacz [WEBADMIN.md](WEBADMIN.md).

## Szablon HTTPS Apache2

Nowy `apache2-webadmin-https.conf.example` jest niezależny od INI. Ustaw nazwę hosta, katalog zasobów i ścieżki certyfikatu/klucza w kopii Apache. Nie zawiera Listen, korzysta z ports.conf dystrybucji; domyślnie dostęp lokalny/statyczny z blokadą API. Brak nowego parametru wykonawczego C++. Zobacz [APACHE2_HTTPS.md](APACHE2_HTTPS.md).

`apache2-webadmin-https-proxy.conf.example` też jest niezależny od INI. Przekazuje dozwoloną listę API na `127.0.0.1:4173` i nie dodaje ustawienia C++, tokena usługi ani upstreamu gniazda Unix. Zobacz [APACHE2_PROXY.md](APACHE2_PROXY.md).


## alpha-0.2.8

Sekcja [security] dodaje login_timeout (domyślnie 30 sekund) i output_timeout (10 sekund), obie 1–3600. Tylko INI/biblioteka, bez nowych opcji CLI. Termin logowania biegnie bezwzględnie od accept do własnego INF, obejmując TLS; termin wyjścia liczy brak postępu wysyłki. Stałe limity: 256 KiB/klient, 16 MiB/hub. Zobacz [ADC_LOGIN.md](ADC_LOGIN.md).


## alpha-0.2.9

INI `[security] close_timeout=2` dopuszcza 1–3600 sekund. To bezwzględny termin końcowego opróżnienia, bez odnawiania przez I/O; brak nowej opcji CLI. Zobacz [ADC_STATUS.md](ADC_STATUS.md).

## Limity sesji i użytkowników — alpha-0.3.12

INI `[users] max_sessions` i `max_users` przyjmują 1..65535, domyślnie 65535. CLI `--max-sessions N` i `--max-users N` nadpisują te wartości. Efektywne sesje = min(max_connections, max_sessions); efektywni użytkownicy = min(efektywne sesje, max_users). Wyższe pułapy są poprawne i nie podnoszą niższych; zero nie wyłącza limitu. Każdy utrzymywany model liczy się jako sesja, także anonimowy TLS. Użytkownicy liczą się od identyfikacji przez closing/closed aż do usunięcia, także podczas powitania. Pełny limit sesji/połączeń zamyka nadmiarowe gniazdo przed alokacją TLS; pełny limit użytkowników daje ograniczone ISTA 211 → własne IQUI przed powitaniem/listą. Log startowy podaje efektywne wartości. [Limits](LIMITS.md) opisuje rozliczanie, typowane bramki i testy.

## Anti-Flood czatu — alpha-0.4.9

Rzeczywisty Network włącza te limity połączenia dla BMSG, DMSG i EMSG. Tempo odnawia budżet ciągle; liczba wiadomości i odkodowane bajty tekstu są obciążane razem. Nieznane/powtórzone klucze, zero i wartości poza zakresem kończą walidację błędem. Nie ma opcji wyłączenia ani nowej flagi CLI. Zakresy, odwracalne ISTA 100, ograniczanie powiadomień i reconnect opisuje [Anti-Flood](ANTI_FLOOD.md).

```ini
[chat]
max_messages_per_second = 5
message_burst = 10
max_bytes_per_second = 32768
byte_burst = 131072
```

## Polityka klienta i powitanie — alpha-0.4.10

Dotychczasowe `[chat]` przyjmuje dodatkowo `max_text_bytes` (1–16384, domyślnie 16384), `public_enabled`, `private_enabled`, `actions_enabled` i `welcome_enabled` (ściśle on/off, domyślnie on), oraz literalne `welcome_message` (UTF-8/NFC, do 4096 bajtów). Puste powitanie jest poprawne tylko przy wyłączeniu. Wartości są sprawdzane przed startem i kopiowane do niemutowalnej polityki adapterów; zmiana wymaga restartu. Nie dodano nadpisania CLI ani edycji WebAdmin. [Chat Configuration](CHAT_CONFIGURATION.md) opisuje komplet dziesięciu kluczy, zakres, stałą odwracalną diagnostykę i własne/wyłączone powitanie.
