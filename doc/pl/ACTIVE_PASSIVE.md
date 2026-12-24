# Active/Passive — alpha-0.5.10

**Bieżący etap — alpha-0.6.9:** [Error Handling](ERROR_HANDLING.md) ujednolica diagnostykę połączeń i wspólny niezmienny routing STA do stałej listy gotowych sesji. Przygotowanie, kolejki odbiorców, diagnostyka zamykania i wyjściowa walidacja STA izolują błędy pamięci; kierowany fatalny status klienta zachowuje sesje huba. Sprawdzają to testy natywne, mieszane ADC/ADCS i ncdc z resetem/błędami/dalszą komunikacją.

**Etap dostarczony w alpha-0.6.8:** [Connection Security](CONNECTION_SECURITY.md) dodaje startową politykę CTM/RCM/gości, zaufane nadania gotowych sesji i ponowną autoryzację przygotowania/wysyłki/echa. Wspólne kontrole IP i portu zachowują działanie zarządzanych profili. Testy natywne, mieszane ADC/ADCS i ncdc obejmują odmowy, podszywanie i dalszą komunikację.

**Etap dostarczony w alpha-0.6.7:** [Transfer Tokens](TRANSFER_TOKENS.md) ujednolica ograniczoną walidację tokenów i własne wartości w Core, CTM/RCM i błędach klientów. Unicode, skrajne spacje i ukośniki pozostają dokładne przy routingu i granicznych handshake ncdc. Niezależne żądania mogą powtarzać token; nie dodano rejestru ani domniemanej korelacji.

**Etap dostarczony w alpha-0.6.6:** [Client Capabilities](CLIENT_CAPABILITIES.md) ujednolica własne migawki trybów TCP IPv4/IPv6 i deklaracji protokołów. Wspólny wybór jawnego CTM/RCM zachowuje polecenie klienta; osobny pomocnik inicjatora wybiera CTM lub RCM i odmawia dla dwóch pasywnych klientów. Sprawdzono zmiany INF, ponowną kontrolę starych planów i zmianę trybu rzeczywistego ncdc.

**Etap dostarczony w alpha-0.6.5:** [Protocol Negotiation](PROTOCOL_NEGOTIATION.md) dodaje do Transfer Core własne wartości protokołu i jawne rozróżnienie zwykłego ADC/1.0 oraz wymagającego TLS ADCS/1.0. Czysty wybór preferencji/możliwości nie obniża wymaganego TLS. CTM/RCM zachowują wybraną nazwę i zgodność rozszerzeń, a odpowiedzi błędów klientów zachowują tokeny. Rzeczywisty ncdc sprawdza TLS klientów z weryfikacją certyfikatu przez oba transporty huba; zachowano regresję pełnego terminala.

**Etap dostarczony w alpha-0.6.4:** [Connection Routing](CONNECTION_ROUTING.md) łączy przyjmowanie i dostarczanie D/E CTM oraz RCM we wspólnym routerze SID, jednym typie niezmiennego pakietu i jednej ścieżce ograniczonych kolejek. Odbiorcami są ustalone okresy życia gotowych sesji: D tylko cel, E cel i niezależne echo źródła. Token nie wybiera odbiorców; zachowano role, walidację, błędy i prywatność. Testy równoległych par używają tego samego tokenu bez mieszania odbiorców.

**Etap dostarczony w alpha-0.6.3:** [ADC RCM](ADC_RCM.md) dodaje własną walidację D/E żądań odwrotnych i routing celu/echa przez Transfer Core, z pasywnym źródłem/aktywnym celem dla rodziny, kontrolą życia/adresu i wspólnymi kolejkami. CTM/RCM współdzielą walidację pól. Rzeczywisty ncdc sprawdza RCM→CTM i handshake obu ról; bez rejestru tokenów oczekujących i obsługi danych plików.

**Etap dostarczony w alpha-0.6.2:** [ADC CTM](ADC_CTM.md) dodaje własną walidację D/E CTM i rzeczywisty routing celu/echa przez Transfer Core, z kontrolą aktywności TCP źródła, życia/adresu, wspólnymi ograniczonymi kolejkami i handshake rzeczywistego ncdc. Protokół/port/token/rozszerzenia zachowują sprawdzony zapis i prywatność. RCM i dane plików pozostają kolejnymi etapami.

**Etap dostarczony w alpha-0.6.1:** [Transfer Core](TRANSFER_CORE.md) dodaje niezależny silnik C++20 koordynacji połączeń: ograniczone własne żądania, role aktywne/pasywne IPv4/IPv6 i niezmienne plany jednej próby związane z sesjami, anulowaniem i ponownymi kontrolami. Wspólna klasyfikacja adresów Users zachowuje Search. Routing CTM/RCM i dane plików pozostają kolejnymi etapami.

**Etap dostarczony w alpha-0.5.13:** [Monitoring wyszukiwań WebAdmin](WEBADMIN_SEARCH.md) dodaje lokalne tempo zapytań/wyników/odmów/kolejek, ograniczony wykres i dostępną tabelę przedziałów. Pierwszy odczyt, przerwy, wykryte zerowanie i błędy rozpoczynają nowy pomiar; pauza/ręczne odświeżanie i lokalne czyszczenie zachowują liczniki łączne. API/ustawienia i izolacja sekretu pozostają.

**Etap dostarczony w alpha-0.5.12:** [Konfiguracja i statystyki wyszukiwania](SEARCH_CONFIGURATION.md) udostępnia 19 liczników SCH/RES huba, wskaźnik przechowywanych okien tokenów z leniwym sprzątaniem i 16 efektywnych ustawień startowych przez uwierzytelnione API tylko do odczytu oraz dwujęzyczną stronę Search WebAdmin. Zakolejkowanie jest odrębne od dostarczenia; UDP między klientami jest wyłączone. Bez treści/historii i API zapisu konfiguracji.

**Etap dostarczony w alpha-0.5.11:** [Search Security](SEARCH_SECURITY.md) dodaje limity liczby i bajtów zapytań oraz wysyłanych/odbieranych wyników na czas życia połączenia, ograniczone powiadomienia, politykę gości/globalną, zaufane uprawnienia sesji i konfigurowalne limity aktywnych wyszukiwań. Kontrola poprzedza routing/rejestrację tokenu. Opcjonalny wymagany token uzupełnia kontrolę właściciela/generacji; bezpośrednie UDP klientów jest poza kontrolą huba.

Weryfikacja lokalna 2026-11-13: **114/114 zestawów CTest przeszło w każdej konfiguracji Debug, Release i ASan/UBSan**, z wymaganymi narzędziami i domyślną kontrolą wycieków. Zakres obejmuje niezależne tryby odpowiedzi, atomową projekcję adresów, IPv4/IPv6 ADC/ADCS, rzeczywiste wysyłanie/odbieranie UDP i powrót do huba w ncdc, MariaDB oraz Apache HTTPS. Brak ostrzeżeń kompilatora. Przeszły build/typecheck WebAdmin, 4 testy Node, 6 testów Chromium i integracja rzeczywistego API C++. Sprawdzono metadane, UTF-8, zgodność języków/linków dokumentacji, składnię zmienionych plików Python, przykładowe INI i białe znaki. Wyniki są lokalne; zdalne CI, pełna macierz systemów/klientów i obciążenie produkcyjne pozostają niezweryfikowane.

Gałąź utworzono bezpośrednio z main `3655cf9175de72fac1ef2e4e3bfdd5ff023469a5`, po scaleniu alpha-0.5.9. Zachowano poprzedni kod i gałęzie; ten etap publikowany jest osobno od main.

## Drogi odpowiedzi wyszukiwania

W [ADC](https://adc.sourceforge.io/ADC.html) możliwości odbierania TCP i UDP są niezależne, osobno dla IPv4 i IPv6. Zapytania nadal przechodzą przez hub według dotychczasowych reguł B/F/D/E SCH. Klient wybiera transport odpowiedzi na podstawie aktualnego publicznego INF wyszukującego: DRES przez hub albo URES bezpośrednio na port UDP klienta. Pasywny odpowiadający klient może wysłać UDP bez ogłaszania własnej możliwości odbierania UDP. Aktywność TCP nie oznacza aktywności UDP ani odwrotnie.

Wydanie udostępnia te deklaracje jako typowane metadane Search Core i sprawdza rzeczywisty ruch klientów. Nie dodaje hubowi nasłuchu/proxy UDP, multicast ani automatycznego wysyłania pakietów. URES jest komunikatem między klientami z nagłówkiem CID, a nie DRES z SID/celem. URES na strumieniu TCP/TLS huba pozostaje poza obsługiwanym profilem. Hub nie może walidować ani liczyć pakietów, które go omijają.

## Model publiczny i metadane odpowiedzi

`users::ProfileData` posiada teraz numeryczne napisy `ipv4` / `ipv6` i opcjonalne 64-bitowe `udp4_port` / `udp6_port`. Konstrukcja profilu sprawdza ograniczoną składnię, rodzinę, brak NUL/strefy/dopisanego portu i zakres portów 0..65535 przed zawężeniem typu. Bajty adresów wchodzą do limitu rozmiaru profilu. Brak lub zero portu nie oznacza użytecznego UDP.

Projekcja ADC `user_from_info` kopiuje I4/I6/U4/U6 wyłącznie ze sprawdzonego ClientInfo. Nadal obowiązuje własność adresu połączenia z jądra: adres zerowy staje się rzeczywistym kanonicznym adresem, a inny IP/rodzina jest odrzucany. Nie dodano zaufanego nadpisania drugiej rodziny. Transakcje INF zatwierdzają razem ClientInfo, User/profil i publiczną zmianę. Anulowanie pustym polem, port zerowy i zmiana SU aktualizują tryb bez ponownego łączenia; błędy danych/alokacji nie publikują częściowej zmiany.

`search/connectivity.hpp` dodaje AddressFamily, ReplyRoute, UdpEndpoint o stałym rozmiarze (bajty sieciowe adresu i port) oraz ReplyPaths. `reply_paths(profile)` nie alokuje pamięci, nie używa DNS, gniazd, zegarów ani testów osiągalności:

| Deklaracja | Model |
| --- | --- |
| Użyteczne I4 + dokładne SU TCP4 | `tcp4=true`; nie oznacza portu UDP. |
| Użyteczne I6 + dokładne SU TCP6 | `tcp6=true`; nie oznacza portu UDP. |
| Użyteczne I4 + dokładne SU UDP4 + U4 1..65535 | Własny opis `udp4`; droga IPv4 to UDP4. |
| Użyteczne I6 + dokładne SU UDP6 + U6 1..65535 | Własny opis `udp6`; droga IPv6 to UDP6. |
| Brak funkcji/adresu/portu albo port zerowy | Dla tej rodziny droga odpowiedzi prowadzi przez hub. |

Nieznana rewizja ani podnapis funkcji nie przyznają obsługi. Adresy nieokreślone, multicast i ograniczony broadcast IPv4 nie tworzą celu; IPv6 ze strefą/link-local lub mapowane IPv4 nie są użytecznymi celami IPv6. Lokalny/prywatny unicast jest poprawny dla lokalnych hubów. Adres numeryczny jest deklaracją, a nie dowodem osiągalności lub poświadczeniem.

`Core::reply_paths(owner)` zwraca bez alokacji własny obraz gotowego User albo brak dla nieistniejącej/niegotowej/zamykanej sesji. `Plan::reply_paths()` zapamiętuje możliwości źródła przy przyjęciu zapytania; kopie/przeniesienia zachowują obraz, a późniejsze INF wpływa na nowe odczyty/plany. Dotychczasowe wybieranie odbiorców SCH, funkcje i oryginalne pola ramki pozostają bez zmian. Metadane przyjęcia nie zastępują aktualnego INF klienta, nie wybierają gniazda huba i nie anulują kolejki po zmianie trybu. Faktyczny transport wybierają klienci; DRES jest dozwolone również do aktywnych UDP.

## Tryb pasywny i UDP

Dotychczasowy ResultRouter nadal waliduje i kieruje DRES do gotowego celu, sprawdza aktywne TO właściciela, gdy podano token, i zachowuje zgodność bez TO. Publiczne UDP nie wyłącza wyników przez hub. Brak lub zero portu pozwala klientowi wrócić do huba bez nowego ustawienia serwera i przepisywania SCH.

W Build 84 hub publikuje zadeklarowany U4/U6 jako zero, gdy odpowiadający mu adres I4/I6 jest nieobecny lub nie nadaje się do użycia. Lista użytkowników, aktualizacje INF i publiczny model Users są dzięki temu zgodne z Search Core. Samo anulowanie adresu wysyła zerowy port w tym samym INF. Przywrócenie adresu ponownie publikuje ostatni zadeklarowany port, jeśli klient go zachował. ncdc 1.23.1 wybiera UDP na podstawie SU i portu, więc po anulowaniu adresu przechodzi na DRES, a po jego przywróceniu wraca do URES.

Dla aktywnego wyszukiwania hub udostępnia istniejący sprawdzony publiczny adres/port/funkcje i przekazuje SCH. Odpowiadający klient wysyła URES do tego celu ze swoim CID, nazwą/rozmiarem/hashem i skopiowanym TO, jeśli było podane. Utrata/duplikaty datagramów, podszywanie i korelacja po stronie klienta są poza kontrolą przyjęcia TCP huba. Zmiana celu nie cofa datagramu wysłanego na wcześniejszy adres/port.

ADCS chroni połączenie z hubem; **nie szyfruje** osobnego datagramu UDP. Nowe testy jawnie używają zwykłego UDP, także z hubem ADCS. [SUDP](https://adc.sourceforge.io/ADC-EXT.html), NAT, hole punching, sondowanie osiągalności i negocjacja transferów nie są implementowane przez ten etap huba. Nie deklaruje się poufności UDP ani walidacji bezpośrednich wyników przez hub.

## Weryfikacja i zakres

`search.connectivity` obejmuje szesnaście kombinacji TCP4/TCP6/UDP4/UDP6, bajty adresów obu rodzin, granice portów i tryby wyłączone, błędne adresy/strefy/rodziny, nieużyteczne cele, dokładne rewizje funkcji, gotowość sesji, obrazy planów, zmiany/anulowanie INF, odrzucanie spoofingu/portów i odczyt bez alokacji oraz atomowe błędy projekcji.

`search.connectivity.process` używa rzeczywistych sesji IPv4/IPv6 ADC i ADCS z obserwatorem, kanonicznych deklaracji, osobnych gniazd UDP klientów, powrotu do DRES po wyzerowaniu/anulowaniu portu i odrzucania podmienionego IP. Surowe peery emulują klientów; ich datagramy nie przechodzą przez parser huba. Dotychczasowe testy funkcji, wyników, tokenów, sesji, kolejek i prywatności pozostają włączone.

`adc.activepassive.ncdc` i `adcs.activepassive.ncdc` korzystają z rzeczywistego zindeksowanego udziału ncdc. Pasywny ncdc wysyła URES na lokalne gniazdo UDP aktywnego wyszukującego z poprawnym CID/tokenem/plikiem/hashem. Port zerowy wyszukującego przywraca DRES przez hub. Następnie ten sam ncdc przechodzi w tryb aktywny: ogłasza port, wysyła zapytanie z tokenem i wyświetla odebrany wynik UDP. Pozostają wcześniejsze próby pasywne, ponowne łączenie i funkcje. Rzeczywisty klient testowany jest z IPv4; surowe peery obejmują IPv6.

Nie dodano opcji CLI/INI, endpointu API, migracji, komunikatu operatora ani kontrolki WebAdmin. Metadane sieciowe są w publicznym INF i wewnętrznych modelach Users/Search, poza logami, licznikami czatu i administracyjnym statusem. Zachowano EN/US kodu, dokumentację US/PL i `languages/us` / `languages/pl`. Testy lokalne nie potwierdzają obciążenia produkcyjnego, NAT/firewall ani pełnej macierzy systemów/klientów.
