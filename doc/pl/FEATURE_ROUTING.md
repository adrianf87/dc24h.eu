# Feature Routing — alpha-0.5.7

**Bieżący etap — alpha-0.6.5:** [Protocol Negotiation](PROTOCOL_NEGOTIATION.md) dodaje do Transfer Core własne wartości protokołu i jawne rozróżnienie zwykłego ADC/1.0 oraz wymagającego TLS ADCS/1.0. Czysty wybór preferencji/możliwości nie obniża wymaganego TLS. CTM/RCM zachowują wybraną nazwę i zgodność rozszerzeń, a odpowiedzi błędów klientów zachowują tokeny. Rzeczywisty ncdc sprawdza TLS klientów z weryfikacją certyfikatu przez oba transporty huba; zachowano regresję pełnego terminala.

**Etap dostarczony w alpha-0.6.4:** [Connection Routing](CONNECTION_ROUTING.md) łączy przyjmowanie i dostarczanie D/E CTM oraz RCM we wspólnym routerze SID, jednym typie niezmiennego pakietu i jednej ścieżce ograniczonych kolejek. Odbiorcami są ustalone okresy życia gotowych sesji: D tylko cel, E cel i niezależne echo źródła. Token nie wybiera odbiorców; zachowano role, walidację, błędy i prywatność. Testy równoległych par używają tego samego tokenu bez mieszania odbiorców.

**Etap dostarczony w alpha-0.6.3:** [ADC RCM](ADC_RCM.md) dodaje własną walidację D/E żądań odwrotnych i routing celu/echa przez Transfer Core, z pasywnym źródłem/aktywnym celem dla rodziny, kontrolą życia/adresu i wspólnymi kolejkami. CTM/RCM współdzielą walidację pól. Rzeczywisty ncdc sprawdza RCM→CTM i handshake obu ról; bez rejestru tokenów oczekujących i obsługi danych plików.

**Etap dostarczony w alpha-0.6.2:** [ADC CTM](ADC_CTM.md) dodaje własną walidację D/E CTM i rzeczywisty routing celu/echa przez Transfer Core, z kontrolą aktywności TCP źródła, życia/adresu, wspólnymi ograniczonymi kolejkami i handshake rzeczywistego ncdc. Protokół/port/token/rozszerzenia zachowują sprawdzony zapis i prywatność. RCM i dane plików pozostają kolejnymi etapami.

**Etap dostarczony w alpha-0.6.1:** [Transfer Core](TRANSFER_CORE.md) dodaje niezależny silnik C++20 koordynacji połączeń: ograniczone własne żądania, role aktywne/pasywne IPv4/IPv6 i niezmienne plany jednej próby związane z sesjami, anulowaniem i ponownymi kontrolami. Wspólna klasyfikacja adresów Users zachowuje Search. Routing CTM/RCM i dane plików pozostają kolejnymi etapami.

**Etap dostarczony w alpha-0.5.13:** [Monitoring wyszukiwań WebAdmin](WEBADMIN_SEARCH.md) dodaje lokalne tempo zapytań/wyników/odmów/kolejek, ograniczony wykres i dostępną tabelę przedziałów. Pierwszy odczyt, przerwy, wykryte zerowanie i błędy rozpoczynają nowy pomiar; pauza/ręczne odświeżanie i lokalne czyszczenie zachowują liczniki łączne. API/ustawienia i izolacja sekretu pozostają.

**Etap dostarczony w alpha-0.5.12:** [Konfiguracja i statystyki wyszukiwania](SEARCH_CONFIGURATION.md) udostępnia 19 liczników SCH/RES huba, wskaźnik przechowywanych okien tokenów z leniwym sprzątaniem i 16 efektywnych ustawień startowych przez uwierzytelnione API tylko do odczytu oraz dwujęzyczną stronę Search WebAdmin. Zakolejkowanie jest odrębne od dostarczenia; UDP między klientami jest wyłączone. Bez treści/historii i API zapisu konfiguracji.

**Etap dostarczony w alpha-0.5.11:** [Search Security](SEARCH_SECURITY.md) dodaje limity liczby i bajtów zapytań oraz wysyłanych/odbieranych wyników na czas życia połączenia, ograniczone powiadomienia, politykę gości/globalną, zaufane uprawnienia sesji i konfigurowalne limity aktywnych wyszukiwań. Kontrola poprzedza routing/rejestrację tokenu. Opcjonalny wymagany token uzupełnia kontrolę właściciela/generacji; bezpośrednie UDP klientów jest poza kontrolą huba.

**Aktualizacja — alpha-0.5.10:** [Active/Passive](ACTIVE_PASSIVE.md) przenosi sprawdzone I4/I6/U4/U6 do publicznego modelu Users i dodaje metadane dróg odpowiedzi TCP/UDP dla każdej rodziny do Search Core oraz niezmiennych planów. Pasywne DRES nadal przechodzi przez hub, a aktywne URES bezpośrednio między klientami. Testowane są zmiany INF, własność adresów i rzeczywiste wysyłanie/odbieranie UDP przez ncdc.

**Aktualizacja — alpha-0.5.9:** [Result Routing](RESULT_ROUTING.md) przekazuje sprawdzone DRES wyłącznie do gotowego celu przez ADC/ADCS. Plan wiąże czas życia sesji oraz — gdy podano TO — generację aktywnego wyszukiwania właściciela celu. Nadal obsługiwane są wyniki bez tokenu. Współdzielone ograniczone kolejki zachowują oryginalne pola bez rozsyłania publicznego, echa do nadawcy i treści w administracji.

Weryfikacja lokalna **alpha-0.5.7** z 2026-11-12: wszystkie **106/106 zestawów CTest** przeszły w Debug, Release i ASan/UBSan z wymaganymi narzędziami integracyjnymi i domyślnym wykrywaniem wycieków, w tym filtry funkcji/awarie, mieszany ADC/ADCS fanout SU/SUP, rzeczywisty ncdc z funkcjami/nazwami/filtrami/TTH, MariaDB i Apache HTTPS. Kompilacje nie emitowały ostrzeżeń. Przeszły produkcyjne budowanie/typecheck WebAdmin, 4 testy Node, 6 testów Chromium i integracja z rzeczywistym API C++. Sprawdzono metadane, UTF-8, zgodność plików językowych/linki dokumentacji, składnię zmienionych skryptów Python, przykładowy INI i białe znaki. Wyniki są lokalne; zdalne CI jest śledzone w GitHub Actions. Pełna macierz systemów/klientów i obciążenie produkcyjne pozostają niezweryfikowane.

Etap oparto bezpośrednio na main `029559af12fa67fb9c9eb94ec3196737b3360a7b` po scaleniu alpha-0.5.6. Zachowano wcześniejszy Search Routing; teraz wybór funkcji otrzymuje własny sprawdzany moduł i rozszerzone testy współpracy klientów.

## Kontrakt wyboru

`search/features.hpp` definiuje Selection, FeatureCode, FeatureError i FeatureFilter. Pierwszy znak identyfikatora to wielka litera ASCII. Każdy z trzech kolejnych znaków może być wielką literą ASCII lub cyfrą. Dopasowanie rozróżnia wielkość liter i pełne kody, takie jak `ADC0` i `ADC1`. Dopuszczalny jest każdy identyfikator o poprawnej składni. Cztery bajty są zapisywane bezpośrednio w wartości 32-bitowej.

Selection zawiera funkcje wymagane i wykluczające. Publiczne INF SU odbiorcy musi zawierać wszystkie wymagane i żadnej wykluczonej. Działają wybory tylko dodatnie, tylko ujemne i mieszane. Pusty Selection dopasowuje wszystkich gotowych użytkowników dla zwykłego routingu B/D/E. Sam FSCH nadal wymaga niepustego nagłówka selektorów. Wspólny limit aplikacyjny to 32; duplikaty, sprzeczne wymagania i niepoprawne nazwy są odrzucane przed kopiowaniem tekstu. Błędne obiekty lokalne i nadmiernie długie nazwy nie powodują częściowej kompilacji ani rejestracji tokenu. Plan posiada sprawdzoną oryginalną kolejność i pisownię.

Filtr kompiluje selektory raz do uporządkowanej tablicy o ograniczonym rozmiarze. Dłuższe listy selektorów przeszukuje binarnie, a dopasowane kody wymagane oznacza w 32-bitowej masce. Dopasowanie nie alokuje pamięci. Powtórzone ogłoszone nazwy mają semantykę zbioru. Walidacja publicznego profilu dopuszcza do 128 ogłoszonych funkcji.

## Integracja sesji i protokołu

Przygotowanie w Core oraz dispatch bezstanowy i z tokenem używają tego samego niezmiennego FeatureFilter. Wybór pochodzi z FSCH; możliwości odbiorcy wyłącznie z aktualnego User/profilu SessionManager utworzonego ze sprawdzonego publicznego INF. HSUP AD... / RM... negocjuje możliwości z hubem i nie dodaje ani nie usuwa publicznego SU. Klient może ogłaszać różne funkcje tymi mechanizmami zgodnie ze [specyfikacją ADC](https://adc.sourceforge.io/ADC.html).

Odbiorcami nadal są gotowe sesje z migawki identyfikatorów życia. Źródło otrzymuje własne F tylko przy dopasowaniu. Puste/anulowane SU spełnia selektory wyłącznie ujemne, ale żadnego dodatniego. Poprawne BINF ... SU... natychmiast wpływa na następne zapytanie; dispatch ponownie sprawdza każdego odbiorcę, więc utrata wymaganej lub dodanie wykluczającej funkcji wstrzymuje wysłanie. Zyskanie funkcji i nowe logowania nie rozszerzają przygotowanej migawki. Negocjujący są pomijani; kontrole źródła/gotowości, rozłączenia/ponownego użycia SID i anulowania pozostają bez zmian.

Walidacja SCH korzysta ze wspólnego parsera FeatureCode. Jeden niezmienny współdzielony SearchFrame zachowuje nagłówek F, kolejność selektorów, kryteria, TO/TR, nieznane pola i pisownię liczb. Brak dopasowania nie przepisuje F na B ani nie rozszerza odbiorców. Pusty fanout od razu zwalnia TO. Błędne selektory nie rezerwują TO i nie kolejkują żądania; stałe odzyskiwalne błędy nie zawierają zapytania. Obowiązuje izolacja awarii kolejek/transportu i limity tokenów. Zobacz [Search Routing](SEARCH_ROUTING.md), [Search Core](SEARCH_CORE.md), [ADC SCH](ADC_SCH.md) i [INF Updates](INF_UPDATES.md).

## Weryfikacja i zakres

Zestaw search.features sprawdza walidację, własność, awarie alokacji, wszystkie kombinacje wymagań/wykluczeń dla reprezentatywnych funkcji i podzbiory ogłoszeń, granicę 32 bitów, nieznane rewizje i brak alokacji. Fanout FSCH dla 270 użytkowników weryfikuje stronicowanie, aktualne wymagania/wykluczenia, późniejsze zyskanie możliwości, nowe sesje, współdzielenie ramek i sprzątanie tokenu. search.features.process testuje fragmentowany mieszany ADC/ADCS, aktualizacje/anulowanie SU, niezależność SUP, udział źródła, 32 selektory, błędy/sprzeczności, zwalnianie tokenów pustych zapytań, źródło/stan i prywatność logów/API/liczników czatu.

`adc.feature.ncdc` i `adcs.feature.ncdc` indeksują mały udział i sprawdzają, czy pasywny ncdc odpowiada na `FSCH ... -TCP4 ...` ramką DRES ze ścieżką pliku i tokenem. Testy Build 84 przełączają też ncdc w tryb aktywny, sprawdzają zerową kolejkę dla `-TCP4` i używają tego samego tokenu w skutecznym zapytaniu `+TCP4`. Funkcje nadawcy wykluczają go z każdego zapytania. ADC sprawdza oryginalne zapytanie i DRES w danych proxy. ADCS sprawdza DRES odebrany przez nadawcę po TLS i szyfrowanie danych przechwyconych przez proxy.

Alpha-0.5.7 wprowadziła routing zapytań według funkcji. Alpha-0.5.9 dodała przekazywanie pasywnych wyników DRES przez hub. Testy regresji Build 84 sprawdzają przekazywanie wyników oraz to, że terminalne rozłączenie usuwa z kolejki niewystawione zapytania i zachowuje ramkę przypiętą przez transport. [Routing wyników](RESULT_ROUTING.md)

Filtr przychodzących nagłówków F w ncdc 1.23.1 obsługuje TCP4. Klienci testowi ADC/ADCS i zestawy C++ sprawdzają selektory mieszane oraz pozostałe ogłaszane kody, w tym nieznane rewizje. [Kod źródłowy ncdc 1.23.1](https://dev.yorhel.nl/download/ncdc-1.23.1.tar.gz)
