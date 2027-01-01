# Search Tokens — alpha-0.5.5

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

**Aktualizacja — alpha-0.5.6:** [Search Routing](SEARCH_ROUTING.md) przekazuje sprawdzone SCH przez rzeczywiste ADC/ADCS: broadcast B/F i D/E związane z życiem celu współdzielą jeden niezmienny pakiet z oddzielnymi ograniczonymi kolejkami. Podane TO jest rejestrowane w Search Core; brak TO nadal jest poprawny. Obowiązują kontrole źródła/stanu/funkcji, jednokrotny dispatch i sprzątanie tokenów. RES/routing wyników pozostaje kolejnym etapem.

Etap oparty bezpośrednio na main `c9b020c0842550862a86988bdcf9b6cb97e6b6b9` po scaleniu alpha-0.5.4. Zachowano wcześniejsze Search Core, SCH, filtry i TTH. Kod/diagnostyka pozostają EN/US UTF-8, z dokumentacją US/PL.

## Rejestr i tożsamość

`search/tokens.hpp` i `src/search/tokens.cpp` udostępniają rejestr `Tokens` dla wątku właściciela. Korzysta on z SessionManager, który musi żyć dłużej od rejestru. Klucz to dokładne **ID życia sesji + zdekodowane TO**, a nie SID, nick, CID, fd ani sam token. Dwaj gotowi właściciele mogą niezależnie użyć takiego samego tokena. Duplikat aktywnego tokena tego samego właściciela jest odrzucany i nie odświeża terminu.

TO zachowuje politykę Query/SCH: niepuste gotowe NFC UTF-8, do 128 bajtów, bez znaków sterujących/formatujących i separatorów wierszy. Spacje, Unicode, wielkość liter i odwrotne ukośniki pozostają nieprzezroczyste i niezmienione. Rejestr nie przycina, nie normalizuje, nie zmienia wielkości liter, nie interpretuje tokena jako ścieżki/polecenia i nie używa jako hasła. Puste, zbyt duże i błędne tokeny są odrzucane; lookup porównuje dokładne bajty bez alokacji i ponownej walidacji Unicode.

Każda przyjęta rejestracja otrzymuje niezerową lokalną generację 64-bitową. ID rosną, błędy alokacji ich nie zużywają, a wyczerpanie nie powoduje zawijania ani ponownego użycia. `TokenHandle` przechowuje generację, właściciela, termin oraz domenę rejestru. Wpis rejestru i kopie uchwytu współdzielą niezmienne bajty tokenu oraz jego stan aktywności. Zachowany uchwyt pozwala odczytać token po zniszczeniu rejestru. Operacja na uchwycie wymaga zgodności domeny rejestru i generacji.

`Tokens::activate(owner, token, now)` zwraca `variant<TokenHandle, TokenError>` i wymaga aktualnie gotowego właściciela. `find(owner, token, now)` zwraca opcjonalną skalarną migawkę `ActiveSearch` (ID, właściciel, termin), nie treść zapytania. `active(handle, now)` sprawdza domenę, bieżącego właściciela, termin i generację. `cancel(handle)` usuwa tylko tę zapisaną generację; ponowne/stare/obce anulowanie zwraca false. Anulowanie jest sprzątaniem: może usunąć wygasły wpis jeszcze nieuprzątnięty. `forget(owner)` usuwa wszystkie zapisane wpisy tego życia sesji.

Po anulowaniu/wygaśnięciu ten sam właściciel może zarejestrować ponownie token przewodowy z nową wewnętrzną generacją. Stary uchwyt nie usunie ani nie wyśle ponownie zastępczego wyszukiwania. **Samo ponownie użyte TO nie odróżnia spóźnionej odpowiedzi na wcześniejsze zapytanie.** Etap nie przyjmuje wyników RES; przyszły adapter musi określić politykę tokenów przewodowych/generacji i kontrole nadawcy/odbiorcy przed deklaracją bezpiecznej korelacji zdalnej. Wewnętrzna generacja sama nie rozwiązuje tej niejednoznaczności protokołu.

## Limity, czas i sprzątanie

| Lokalna polityka biblioteki | Domyślnie | Dopuszczalne granice |
| --- | --- | --- |
| Wszystkie zapisane wyszukiwania | 4096 | 1–65535 |
| Zapisane wyszukiwania właściciela | 8 | 1–64, nie więcej niż limit ogólny |
| Czas życia | 60 sekund | 1–3600 sekund |
| Token | Istniejący limit 128 bajtów | Dokładne zdekodowane TO gotowego NFC |

Limity konstruktora są polityką aplikacji, nie nowymi polami ADC, limiterem sieciowym, ustawieniami INI ani deklaracją interoperacyjności. `first_id` może ustalić początek lokalnego strumienia ID nowej domeny; zero jest błędne, a UINT64_MAX jest ostatnią dostępną generacją.

Wywołujący dostarcza `users::TimePoint` zegara monotonicznego; rejestr nie odczytuje zegara i nie uruchamia wątku/timera. Obserwowany czas jest ograniczany monotonicznie, więc próbki wsteczne nie wydłużają terminów ani nie odtwarzają wygasłych wpisów. Wygaśnięcie następuje przy `now >= expires`. Dodawanie czasu nasyca się na maksimum zegara bez przepełnień; nowy wpis bez dodatniego pozostałego czasu życia jest odrzucany. Duplikaty, odmowy przyjęcia i lookup wyników nie wydłużają terminu.

Uporządkowany indeks właściciela/tokena umożliwia ograniczone zliczanie wpisów właściciela i lookup bez alokacji. Lista wygaśnięć łączy stabilne wpisy w kolejności terminów. Każdy wpis przechowuje swój iterator mapy, co pozwala usunąć wygasłe wpisy bez ponownego wyszukiwania. Oba indeksy zatwierdzają wpis razem. Po błędzie alokacji rejestr usuwa częściowy wpis i zachowuje bieżącą generację. Uchwyt jest całkowicie przydzielony przed publikacją, a późniejsze przeniesienia nie alokują. Awarie biblioteki Unicode/alokatora C są osobne od kampanii alokacji C++.

Aktywacja i odczyt usuwają wygasłe wpisy. Odczyt dla niegotowego lub brakującego właściciela usuwa jego wpisy. Po osiągnięciu globalnego limitu rejestr wywołuje `prune(now)`, zanim odmówi przyjęcia tokenu. Przegląd usuwa wpisy zamkniętych sesji i zapamiętuje wersję listy obecności. Do zmiany tej wersji kolejne wywołania usuwają jedynie wygasłe wpisy, ponieważ nowe tokeny mogą rejestrować tylko gotowe sesje. `size()` podaje liczbę zapisanych wpisów, w tym oczekujących na sprzątnięcie po zamknięciu sesji. `find`, `active`, `cancel`, `forget` i `prune` są bezalokacyjne i `noexcept`.

## Cykl życia Search Core

W Build 84 pętla zdarzeń huba wywołuje `Core::expire_searches(now)` przy każdym przebiegu konserwacji, także przy braku ruchu. Wygasłe wpisy usuwa przez indeks terminów bez przeglądania aktywnych właścicieli. Kopie uchwytów współdzielą niezmienne bajty tokenu, dzięki czemu dystrybucja ADC zachowuje oryginalną ramkę i generację podczas kolejkowania oraz wycofuje tę rejestrację, gdy żadna ramka nie trafi do kolejki.

`Core::start` sprawdza gotowość nadawcy, własność źródła, kryteria i zakres zapytania. Weryfikuje dostępność tokenu i limity przed zebraniem identyfikatorów odbiorców. Po utworzeniu listy odbiorców rejestr przydziela generację i publikuje token. Wynikiem jest `variant<ActivePlan, Error, QueryError, TokenError>`. Po błędzie alokacji generacja pozostaje dostępna dla następnego przyjętego wyszukiwania. Bezstanowe `prepare` i `dispatch(Plan, sink)` koordynują wyszukiwanie bez rezerwacji TO.

`ActivePlan` posiada Plan i TokenHandle. `dispatch(activePlan, sink, now)` sprawdza domenę Core, nadawcę i rejestrację tokenu przed rozpoczęciem dystrybucji. Każde przekazanie uwzględnia bieżącą gotowość odbiorcy i jego funkcje. Między przekazaniami router bezpośrednio sprawdza stan pierwotnej rejestracji. Anulowanie lub wygaśnięcie tokenu wewnątrz funkcji kolejkującej zatrzymuje dystrybucję do pozostałych odbiorców. Raport uwzględnia kopie przyjęte wcześniej do kolejek. Po przygotowaniu funkcji kolejkującej dystrybucja jest bezalokacyjna. Wyjątek funkcji kolejkującej jest przekazywany po ewentualnej częściowej dystrybucji.

`complete(activePlan)` anuluje tę generację. Udany dispatch pozostawia wyszukiwanie aktywne na czas odpowiedzi; przyjęcie do kolejki nie oznacza ukończenia. `find_search(owner, token, now)` udostępnia lokalną aktywną tożsamość, a `prune_searches(now)` sprząta. Plany/uchwyty wywołującego nie anulują wpisu przy zniszczeniu, więc wymagane jest jawne zakończenie albo ograniczone wygaśnięcie. Śledzenie tokenów nie dodaje automatycznej ochrony przed wielokrotnym dispatch/replay; zaufane adaptery nadal odpowiadają za jednorazowe planowanie, walidację wyników i kolejki. Dispatch zwykłego Plan pozostaje dostępny i nie sprawdza tego rejestru.

## Granica rzeczywistego ADC/ADCS

[Specyfikacja ADC SCH](https://adc.sourceforge.io/ADC.html) definiuje opcjonalne TO. Od alpha-0.5.6 [Search Routing](SEARCH_ROUTING.md) wywołuje Core::start dla poprawnych zapytań z TO, a brak TO obsługuje bez rejestracji i tworzenia sztucznego tokena. Odmowy duplikatu/limitu nie są rozsyłane, dispatch bez przyjętych kopii/pustej selekcji kończy token, a disconnect usuwa wpisy właściciela. Poprawny routing nie wysyła potwierdzenia. RES pozostaje nieobsługiwane; generacje nie rozwiązują niejednoznaczności spóźnionych wyników z ponownie użytym TO.

Nie dodano routingu wyników, odpowiedzi UDP, historii bazy, sterowania wyszukiwaniem API/UI, komunikatu operatora ani konfiguracji. Klucze/metadane rejestru pozostają tymczasowe; kryteria istnieją tylko w Query/Plan należących do wywołującego. Token, ID wyszukiwania, treść, nazwa pliku i TTH nie są eksportowane do logów, liczników czatu, magazynu, API ani WebAdmin. Zachowano istniejące `languages/us` i `languages/pl`. Metadane serwera/WebAdmin przechodzą razem na alpha-0.5.5.

## Weryfikacja

Weryfikacja lokalna **alpha-0.5.5** z 2026-11-12: wszystkie **100/100 zestawów CTest** przeszły w Debug, Release i ASan/UBSan z wymaganymi narzędziami integracyjnymi i domyślnym wykrywaniem wycieków, w tym cykl życia/awarie tokenów, rzeczywiste ADC/ADCS odmowy/ponowne użycie/prywatność, ncdc, MariaDB i Apache HTTPS. Kompilacje nie emitowały ostrzeżeń. Przeszły budowanie produkcyjne/typecheck WebAdmin, 4 testy Node, 6 testów Chromium i integracja z rzeczywistym API C++. Sprawdzono metadane, UTF-8, zgodność plików językowych/linki dokumentacji, składnię zmienionych skryptów Python, przykładowy INI i białe znaki. Zapisane wyniki są lokalne; zdalne CI jest śledzone w GitHub Actions. Pełna macierz systemów/klientów i obciążenie produkcyjne pozostają niezweryfikowane.

`search.tokens` sprawdza nieprzezroczyste tokeny case/Unicode i dokładne limity bajtów, niezależnych właścicieli, pierwszeństwo stanu/źródła, duplikaty bez odświeżenia, granice wygaśnięć/czas wsteczny/skrajny, limity ogólne/właściciela, disconnect/ponowne SID, kopie/przeniesienia/stare/obce/ten sam adres uchwytów, wyczerpanie ID, sprzątanie/dispatch bez alokacji, projekcję SCH/TTH, zakończenie/anulowanie w trakcie dispatch Core oraz transakcyjny rollback alokacji obu indeksów i startu Core. Wcześniejsze testy Core/filtrów/TTH/parsera pozostają włączone.

`search.tokens.process` używa rzeczywistego ADC/ADCS do powtarzanych zapytań z tym samym tokenem ponad domyślny limit właściciela, drugiego właściciela, błędnych duplikatów TO, TTH, braku/samego tokena, disconnect/reconnect i nieobsługiwanego RES. Uporządkowane bariery INF/czat potwierdzają brak fanout; kontrole API/logów potwierdzają prywatność tokena/treści i niezmienione liczniki czatu dla wyszukiwań. Istniejące rzeczywiste testy ncdc nazw/filtrów i TTH pozostają na obu transportach; brak opcjonalnego TO nadal jest poprawny. Testy transportu potwierdzają granicę odrzuconego wyszukiwania, nie udane aktywne zdalne wyszukiwanie/wyniki.

Powtórz standardowe Debug/Release/ASan i `ctest --test-dir build-debug -R 'search\.|adc.sch|ncdc' --output-on-failure -j 4`, następnie całą serię. Zobacz [TESTING.md](TESTING.md), [Search Core](SEARCH_CORE.md), [ADC SCH](ADC_SCH.md), [ROADMAP.md](ROADMAP.md) i [CHANGELOG.md](../../CHANGELOG.md). Gałąź zachowuje historię i nie scala się automatycznie do main.
