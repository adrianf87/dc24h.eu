# Lokalne API administracyjne

Odpowiedź prywatnego API statusu wymaga `api_version: "v1"`, `server.product_id: "dc24h"` i `server.name: "dc24h.eu"`. Pole `server.version` zawiera wersję programu. Nowy WebAdmin odrzuca odpowiedzi Twilight i High Starter. Aktualizuj i wycofuj hub razem z WebAdminem. Zobacz [migrację i wycofanie](REBRAND_MIGRATION.md).

**beta-0.1 Linia beta:** [Kanał wydania](BETA.md) zgłasza `beta-0.1` i zachowuje zachowanie alpha-0.9.17. Schemat v9 pozostaje bez zmian.
**alpha-0.9.17 Zależności:** [Kontrola bibliotek i testy bezpieczeństwa](DEPENDENCIES.md) sprawdza pliki wykonywalne huba, lockfile WebAdmin i zarejestrowane testy bezpieczeństwa. Schemat v9 pozostaje bez zmian.
**alpha-0.9.16 Testy przeciążenia:** [Przeciążenie i długotrwała praca](STRESS.md) powtarza istniejące limity ramek, klientów, logowania, czatu i sesji przez stałą liczbę rund. Odmowy zostają. Zajętość wraca do zera. Schemat v9 pozostaje bez zmian.
**alpha-0.9.15 Bezpieczeństwo pamięci:** [AddressSanitizer, UBSan i ThreadSanitizer](MEMORY_SAFETY.md) są osobnymi trybami budowania. Zachowanie huba pozostaje takie same. Schemat v9 pozostaje bez zmian.
**alpha-0.9.14 Optymalizacja:** [Pamięć i routing C++20](OPTIMIZATION.md) publikuje każdą ramkę routingu w jednej alokacji i kolejkuje listę powitalną z już zmierzonego kodowania. Bajty protokołu pozostają takie same. Schemat v9 pozostaje bez zmian.
**alpha-0.9.13 Profilowanie:** [Wykrywanie wąskich gardeł alpha-0.8](PROFILING.md) szereguje stały zestaw decyzji uprawnień, moderacji i ról w procesie. To nie jest profiler próbkujący ani deklaracja pojemności. Schemat v9 pozostaje bez zmian.
**alpha-0.9.12 Pomiary:** [Pomiary wydajności alpha-0.8](BENCHMARK.md) mierzy stały zestaw decyzji uprawnień i moderacji w procesie. To nie jest deklaracja pojemności ani test obciążenia. Schemat v9 pozostaje bez zmian.
**alpha-0.9.11 Monitorowanie:** [CPU, pamięć, sesje i opóźnienia](MONITORING.md) publikuje jedną próbkę procesu i liczniki sesji na istniejącym statusie z bearer. To nie jest monitor hosta ani zapisana historia. Schemat v9 pozostaje bez zmian.
**alpha-0.9.10 Logowanie:** [Bezpieczne logi i rejestrowanie zdarzeń](LOGGING_SECURITY.md) utrzymuje plik logu jako prywatny dla właściciela i zapisuje stałe skutki bezpieczeństwa bez danych klienta. To nie jest audyt produkcyjny. Schemat v9 pozostaje bez zmian.
**alpha-0.9.9 Bezpieczeństwo systemu:** [Utwardzenie usługi Debian i Ubuntu](SYSTEM_SECURITY.md) dodaje jeden przykład systemd, który uruchamia hub jako zablokowanego użytkownika systemowego bez nowych uprawnień i ze ścisłym systemem plików. Budowanie nie instaluje ani nie uruchamia tej usługi. Schemat v9 pozostaje bez zmian.
**alpha-0.9.8 Bezpieczeństwo bazy danych:** [Kopia MariaDB i obsługa awarii](DATABASE_SECURITY.md) zapisuje jedną spójną kopię tylko dla właściciela, gdy operator o to poprosi, i odtwarza ją wyłącznie do pustych tabel tego samego schematu. Utracone potwierdzenie nie jest powtarzane. Kopie poza hostem zostają przy operatorze. Schemat v9 pozostaje bez zmian.
**alpha-0.9.7 Bezpieczeństwo API:** [Uprawnienia, sesje i CSRF](API_SECURITY.md) wymaga identyfikatora sesji i sekretu CSRF przy każdym wywołaniu utrzymaniowym poza dowodem hasła. Sam grant nie czyta już danych. Skopiowanie wszystkich trzech wartości z pamięci strony nadal działa do końca slotu. Schemat v9 pozostaje bez zmian.
**alpha-0.9.6 Bezpieczeństwo konta:** [Hasła, GPA/PAS i ochrona sekretów](ACCOUNT_SECURITY.md) odmawia hasła ADC identycznego z hasłem konta i odszyfrowuje to hasło dopiero po budżecie prób konta i sprawdzeniu bana. Zgadywanie online, przechwycony PAS przy wyłączonym require_tls oraz kubełki czyszczone restartem zostają. Schemat v9 pozostaje bez zmian.
**alpha-0.9.5 Bezpieczeństwo TLS:** [Polityka certyfikatu i szyfrów ADCS](TLS_SECURITY.md) sprawdza certyfikat liścia huba przed nasłuchem i ogranicza ADCS do TLS 1.2 i 1.3 AEAD. Zaufanie, nazwa hosta, HTTP/2, OCSP i automatyczne odnawianie pozostają osobną pracą. Schemat v9 pozostaje bez zmian.
**alpha-0.9.4 Limity ruchu:** [Spam i nadmierny ruch obecności](TRAFFIC_LIMITS.md) ogranicza aktualizacje INF gotowej sesji przed rozesłaniem. Budżety czatu, wyszukiwania i transferów zostają. Schemat v9 pozostaje bez zmian. Limit pasma i publiczna brama pozostają osobną pracą.
**alpha-0.9.3 Bezpieczeństwo sieci:** [Ochrona połączeń TCP, timeouty i limity buforów](NETWORK_SECURITY.md) ogranicza kolejkę nasłuchu, bufory jądra wysyłania i odbioru każdego przyjętego gniazda oraz TCP user timeout. Dotychczasowe timeouty aplikacji i kolejki wyjścia zostają. Schemat v9 pozostaje bez zmian. Limit pasma i publiczna brama pozostają osobną pracą.
**alpha-0.9.2 Bezpieczeństwo ADC:** [Walidacja parsera, fuzzing i kontrola protokołu](ADC_SECURITY.md) sprawdza każdą sparsowaną ramkę klienta względem profilu poleceń huba, zanim zmieni się stan sesji. Deterministyczna kampania fuzzingu w procesie spina parser, dekoder strumienia i ten profil. Schemat v9 pozostaje bez zmian. Fuzzing sterowany pokryciem i publiczna brama pozostają osobną pracą.
**alpha-0.9.1 Model zagrożeń:** [Analiza zagrożeń huba i WebAdmin](THREAT_MODEL.md) zapisuje aktywa, aktorów, granice zaufania i ryzyko szczątkowe obecnego huba oraz lokalnego WebAdmin. Nie dodaje mechanizmu, zmiany schematu, publicznej bramy ani produkcyjnego audytu. Zdalny dostęp administratora pozostaje osobną pracą.
**alpha-0.8.15 Sesje bezpieczeństwa:** [Kontrola dostępu, CSRF, sesje i limity żądań](SECURITY_SESSIONS.md) wiąże każdy grant w pamięci procesu z publicznym identyfikatorem sesji i osobnym sekretem CSRF. Zapisy utrzymaniowe wymagają obu wartości na tym samym slocie. Każda sesja przyjmuje 24 żądania w ciągu 10 sekund. Odczyty nadal wymagają tylko grantu. Wartości zostają w pamięci procesu, nie w SQL, ciasteczkach ani pamięci przeglądarki. Publiczna brama z uwierzytelnieniem pozostaje osobną pracą.
**alpha-0.8.14 Proxy HTTPS Apache2:** [Odwrotne proxy HTTPS i ochrona API](APACHE2_PROXY.md) przekazuje dozwoloną listę API WebAdmin do adaptera na loopbacku. Token bearer klienta, ciasteczka i tożsamość z nagłówków proxy są usuwane. Gniazdo Unix C++ i token usługi pozostają poza Apache. Domyślnie dostęp jest lokalny.
**alpha-0.8.13 Zarządzanie WebAdmin:** [Zarządzanie banami, kontami i rolami](WEBADMIN_MANAGEMENT.md) pokazuje, które obszary utrzymania dopuszcza bieżący grant, i prowadzi do istniejących stron kont, ról i banów. Strona nie wykonuje tych zapisów. Zapis konfiguracji, bieżąca administracja huba oraz kick i mute w przeglądarce pozostają poza tą stroną.
**alpha-0.8.12 Użytkownicy WebAdmin:** [Lista użytkowników i działania moderacyjne](WEBADMIN_USERS.md) publikuje katalog gotowych sesji oraz dwujęzyczną stronę decyzji kick, mute i unmute. Strona nie wysyła tych poleceń, nie tworzy banów i nie ujawnia CID, IP, konta ani pól profilu. Polecenia kick pozostają w uwierzytelnionym kliencie Direct Connect.
**alpha-0.8.11 Panel WebAdmin:** [Panel główny i statystyki](WEBADMIN_DASHBOARD.md) dodaje stałe podsumowanie istniejących liczników procesu do uwierzytelnionej migawki statusu oraz dwujęzyczną stronę WebAdmin. Listy kont, rekordy banów, wiersze audytu, zapisy konfiguracji i bieżąca administracja huba pozostają poza tym panelem.
**alpha-0.8.10 API administracyjne:** [Udowodniony dostęp administracyjny](ADMIN_API.md) wymaga hasła aktywnego konta przed odczytem i zapisem konserwacyjnym. Token procesu pozostaje poświadczeniem transportu. Zapisy konfiguracji i bieżąca administracja huba pozostają w planach.
**alpha-0.8.9 Dziennik audytu:** [Historia udanych działań konserwacyjnych](AUDIT_LOGS.md) jest zapisywana w schemacie v9. Aktywne konto z uprawnieniem audit.read wyświetla tę historię. Kick i wyciszenie na żywo, odmowy, hasła oraz dowolny tekst powodu pozostają poza zapisem. Zapis konfiguracji i administracja huba pozostają w planach.

**alpha-0.8.8 Reguły moderacji:** [Wspólne sprawdzenie uprawnienia i celu](MODERATION_RULES.md) obejmuje kick, mute, unmute oraz bany konta, CID i adresu IP, razem z cofaniem. Schemat v8 pozostaje bez zmian.

**alpha-0.8.7 Mute:** [Moderacja czatu publicznego i prywatnego](MUTE.md) wdraża users.mute z uwierzytelnioną hierarchią, flagami sesji, +mute/+unmute i prywatnymi agregatami. Schemat v8 pozostaje bez zmian. Zastępuje wcześniejsze opisy planowanego mute.

**alpha-0.8.6 Temporary Bans:** [Czas trwania, automatyczne wygaśnięcie i czas serwera w UI](TEMPORARY_BANS.md) rozwijają Ban Core bez zmiany schematu v8 i migracji SQL 1–8. Nowy kontrakt czasu trwania i filtrów API opisano w podanym dokumencie.

**alpha-0.8.5 Ban Core:** [Trwałe blokady wejścia kont/CID/IP](BAN_CORE.md) dodają jawny schemat v8, dodawanie/cofanie z hasłem, egzekwowanie ze startu i wygaśnięcie. Admin Core ma dziesięć poleceń; users.ban/blocks.manage działają. Zastępuje wcześniejsze opisy v7/planowanych banów.

**alpha-0.8.4 Kick:** [Wyrzucanie aktywnych sesji](KICK.md) dodaje prywatne polecenie +kick, hierarchię, komunikaty końcowe, natychmiastowe odcięcie routingu i liczniki. Operacje serwisowe i schemat v7 pozostają.

**alpha-0.8.3 Admin Core:** [Centralny silnik poleceń serwisowych](ADMIN_CORE.md) obsługuje API kont i CLI Ownera, izolację punktów dostępu, wyniki, prywatny katalog i liczniki procesu. Dowody haseł, transakcje i schemat v7 pozostają.

**alpha-0.8.2 Operators:** [Spis zespołu i lokalne tworzenie/przekazanie własności](OPERATORS.md) zastępują wcześniejsze ograniczenia bootstrap/przekazania Ownera. Schemat v7 i zwykła ochrona Ownera pozostają.

**alpha-0.8.1 Permissions:** [model siedmiu ról i uprawnień](PERMISSIONS.md) dodaje nazwane klucze, jawne rangi, ograniczone delegacje VIP, kick gości i transakcyjne zmiany roli. Jawna migracja v7 rozszerza role kont bez zmiany wcześniejszego SQL. Mute, bany, audyt i zapis konfiguracji mają definicje polityki; ich silniki pozostają planowane. Globalne limity obowiązują też Ownera.

**alpha-0.7.15 Configuration:** [startowe ustawienia bazy i logowania](DATABASE_AUTH_CONFIGURATION.md) dodają wspólne dziedziczenie timeoutów, zakresy także przy wyłączonym logowaniu, bezpieczny podgląd --show-configuration i stronę Konfiguracja EN/PL tylko do odczytu. Migawki nie zawierają poświadczeń ani prywatnych ścieżek; zmiany wymagają sprawdzenia i restartu. CI sprawdza cztery logiczne CPU na runner i używa nproc bez stałego limitu workerów. Nie czekamy na zdalne CI.

**alpha-0.7.14 WebAdmin Accounts:** [lokalne zarządzanie kontami](WEBADMIN_ACCOUNTS.md) dodaje stronicowanie metadanych, tworzenie wyłączonych kont, aktywację, wyłączenie/reset i zmianę hasła przez osobny program bez listenerów huba. Przed zapisem zatrzymaj hub; operacje chronią hasło administratora i rewizje. Schemat v6 i migawki uwierzytelniania pozostają. CI używa czterech workerów na polecenie; nie czekamy na jego zakończenie.

**alpha-0.7.13 Database Resilience:** [jawne odnowienie połączenia i niezależne limity czasu](DATABASE_RESILIENCE.md) dodają pojedynczą próbę reconnect w wątku właściciela, ponowną walidację pliku hasła oraz ochronę przed powtarzaniem SQL i zastąpieniem aktywnej transakcji. Schemat v6 i migawki uwierzytelniania pozostają. CI korzysta z runnerów GitHub-hosted Ubuntu 24.04; nie czekamy na jego zakończenie. Ten wpis zastępuje wcześniejsze opisy braku reconnect.

**alpha-0.7.12 Anti-Bruteforce:** [wspólne limity prób logowania](ANTI_BRUTEFORCE.md) dodają ograniczone pamięciowo budżety globalne/IP/konta, automatyczne odnawianie i ogólną odmowę dla ADC/ADCS oraz reconnect. Sukces nie zwraca prób; każda rola podlega limitom. Stan pozostaje w pamięci i nie zmienia kont w bazie.

**Aktualny etap — alpha-0.7.2:** [Migracje bazy danych](DATABASE_MIGRATIONS.md) dodają uporządkowany kompilowany katalog SQL, dokładne sumy, odczyt `--database-status`, zachowanie v1 przy aktualizacji i trwały stan applying/applied przyszłych zmian po inicjalizacji. Migracje pozostają jawne; bez schematu aplikacji i automatycznego odtwarzania DDL.

**Etap dostarczony w alpha-0.7.1:** [Database Core](DATABASE_CORE.md) dodaje typowane parametry, ograniczone wyniki na własność, metadane zapisu i transakcje RAII właściciela wątku, z redakcją błędów, blokadą zatwierdzania po błędzie i zamykaniem połączenia bez odtwarzania zapisów. Zachowano lokalne poświadczenia/migracje i CI wyłącznie na Ubuntu.

**Etap dostarczony w alpha-0.6.13:** [Konfiguracja transferów](TRANSFER_CONFIGURATION.md) dodaje dokładną ograniczoną politykę startową `allowed_protocols`, wspólne egzekwowanie CTM/RCM w Core oraz efektywne limity/protokoły tylko do odczytu w zabezpieczonym API i dwujęzycznej stronie Połączenia. Domyślne wartości zachowują routing; zmiany wymagają restartu.

**Etap dostarczony w alpha-0.6.12:** [Monitoring transferów WebAdmin](WEBADMIN_TRANSFERS.md) dodaje obserwowane tempo CTM/RCM, odmów i kopii kolejek, ograniczony wykres oraz dostępną tabelę na stronie Połączenia. Lokalne obserwacje zerują się po błędzie, wykrytym restarcie i dłuższej przerwie; wspólne odpytywanie, pauza/ręczne odświeżanie, lokalne czyszczenie i EN/PL zachowują liczniki łączne oraz izolację poświadczeń.

**Etap dostarczony w alpha-0.6.11:** [Transfer Statistics](TRANSFER_STATISTICS.md) dodaje stałe zbiorcze liczniki wyników CTM/RCM, kolejek/błędów i raportów klientów, rozszerzenie zabezpieczonego API oraz dwujęzyczny monitoring Połączeń.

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

**Aktualizacja — alpha-0.5.8:** [ADC RES](ADC_RES.md) dodaje typowany parser DRES z własnymi danymi i rzeczywistą walidację ADC/ADCS nazw, rozmiarów, slotów, tokenów i kanonicznych korzeni TTH po kontroli sesji/źródła. Błędy semantyczne są odwracalne i nie ujawniają treści; poprawne wyniki otrzymują jawną informację o oczekującym routingu. Korelacja tokenów, przekazywanie wyników i UDP pozostają kolejnymi etapami.

**Aktualizacja — alpha-0.5.7:** [Feature Routing](FEATURE_ROUTING.md) kompiluje selektory FSCH raz i korzysta z aktualnego publicznego INF SU: wszystkie wymagane, żadna wykluczająca. Negocjacja SUP jest niezależna. Zmiany możliwości, udział źródła, nieznane rewizje i limity sprawdzono przez ADC/ADCS i rzeczywisty ncdc. RES/routing wyników pozostaje kolejnym etapem.

**Etap dostarczony w alpha-0.5.6:** [Search Routing](SEARCH_ROUTING.md) przekazuje sprawdzone SCH przez rzeczywiste ADC/ADCS: broadcast B/F i D/E związane z życiem celu współdzielą jeden niezmienny pakiet z oddzielnymi ograniczonymi kolejkami. Podane TO jest rejestrowane w Search Core; brak TO nadal jest poprawny. Obowiązują kontrole źródła/stanu/funkcji, jednokrotny dispatch i sprzątanie tokenów. RES/routing wyników pozostaje kolejnym etapem.

**Etap dostarczony w alpha-0.5.5:** [Search Tokens](SEARCH_TOKENS.md) dodaje ograniczony rejestr życia sesji/TO, lokalne generacje wyszukiwań, terminy ważności, anulowanie i jawne API aktywnych wyszukiwań Core. Nadal można przygotować plan bez rejestracji; odrzucone rzeczywiste SCH nie rezerwuje tokenów. Korelacja/routing wyników i administracja wyszukiwaniem pozostają kolejnymi etapami.

**Etap dostarczony w alpha-0.5.4:** [TTH Search](TTH_SEARCH.md) przekazuje pełny 192-bitowy hash pliku z SCH do niezmiennych zapytań/planów Core, opisów i filtrów. Zapytania z samym hashem lub łączone używają dokładnej równości i zachowują dodatkowe kryteria. Testowane są rzeczywiste zapytania TTH ncdc ADC/ADCS; routing zapytań/wyników pozostaje kolejnym etapem.

**Etap dostarczony w alpha-0.5.3:** [Search Filters](SEARCH_FILTERS.md) dodaje skompilowane filtry nazw/ścieżek Unicode bez rozróżniania wielkości liter, alternatywy rozszerzeń, domknięte/dokładne limity bajtów i typ plik/katalog dla sprawdzonych opisów. Zapytania z samymi filtrami i nieprzezroczyste tokeny NFC przechodzą do Search Core. Dopasowanie nie alokuje pamięci; routing/wyniki, indeksy i administracja wyszukiwaniem pozostają kolejnymi etapami.

**Etap dostarczony w alpha-0.5.2:** [ADC SCH](ADC_SCH.md) dodaje własny typowany parser SCH i odbiór w ADC/ADCS po sprawdzeniu stanu/źródła. Sprawdza pola, selektory, limity i kanoniczne TR; poprawne zapytania otrzymują informację o braku routingu, błędne semantycznie odwracalną odmowę, a zapytania bez kryteriów są pomijane. Routing/wyniki pozostają kolejnymi etapami.

**Etap dostarczony w alpha-0.5.1:** [Search Core](SEARCH_CORE.md) dodaje niezależną bibliotekę C++20 dla ograniczonych, niezmiennych zapytań tekstowych, wyboru gotowych sesji/funkcji oraz dispatch związanego z czasem życia i domeną silnika. Parser, serializacja i podłączenie SCH/RES do transportu pozostają kolejnymi etapami; działający serwer nadal zwraca jawną odmowę nieobsługiwanej komendy.

**Etap dostarczony w alpha-0.4.12:** [Statystyki czatu WebAdmin](WEBADMIN_CHAT.md) dodają osobny widok Czat z dziewięcioma licznikami zbiorczymi, sekcjami wiadomości/kolejek, opisami US/PL, odświeżaniem, obsługą błędów/restartu i bezpiecznym eksportem.

**Etap dostarczony w alpha-0.4.11:** [Chat Logging](CHAT_LOGGING.md) dodaje opcjonalne logi wyników bez treści, z limitem tempa, oraz nasycane liczniki klienckiego B/D/E MSG w uwierzytelnionym API i WebAdmin US/PL. Przyjęcie do kolejki jest odróżnione od dostarczenia przez transport.

**Etap dostarczony w alpha-0.4.10:** [Chat Configuration](CHAT_CONFIGURATION.md) grupuje startowe ustawienia czatu i dodaje limit odkodowanego tekstu, niezależne przełączniki publicznego/prywatnego/akcji i opcjonalne własne powitanie. Domyślne wartości zachowują działanie; odwracalne odmowy nie omijają walidacji ani Anti-Flood.

**Etap dostarczony w alpha-0.4.9:** [Anti-Flood](ANTI_FLOOD.md) dodaje włączone budżety liczby i odkodowanych bajtów B/D/E dla połączenia, konfigurowane w `[chat]`. Nadmiarowe wiadomości są odrzucane przed rozsyłaniem z ograniczoną odwracalną diagnostyką; walidacja i ogólne limity pozostają.

**Etap dostarczony w alpha-0.4.8:** [Chat Validation](CHAT_VALIDATION.md) centralizuje sprawdzanie tekstu, SID i gotowości/własności nadawcy w obu adapterach. Wybór życia odbiorcy i ponowna kontrola dispatch pozostają obowiązkowe; systemowe IMSG jest oddzielone.

**Etap dostarczony w alpha-0.4.7:** [Hub Messages](HUB_MESSAGES.md) dodaje zaufane systemowe IMSG powiązane z życiem sesji i stałe powitanie po własnym BINF. Klient nie może nadawać komunikatów systemowych; zachowano limity kolejek i gotowość przy końcowym LF.

**Etap dostarczony w alpha-0.4.6:** [Message Flags](MESSAGE_FLAGS.md) centralizuje dekodowanie PM/ME i kanoniczne wyjście kodeka oraz obu adapterów czatu. Brak ME, ME0 i ME1 pozostają rozróżniane; PM nie nadaje uprawnień do dostarczania.

**Etap dostarczony w alpha-0.4.5:** [Message Routing](MESSAGE_ROUTING.md) centralizuje wybór zakresu MSG i dostarczanie do ograniczonych kolejek. Plany są powiązane z domeną macierzystego Chat Core i ID życia sesji; prywatne wiadomości nigdy nie trafiają zastępczo na czat publiczny.

**Etap dostarczony w alpha-0.4.4:** [Private Chat](PRIVATE_CHAT.md) dodaje DMSG tylko do celu i EMSG do celu oraz nadawcy, pojedyncze wiadomości do siebie, powiązanie celu z ID życia i kontrolę PM. Czat publiczny pozostaje oddzielony; grupy/historia/moderacja to kolejne etapy.

**Etap dostarczony w alpha-0.4.3:** [Public Chat](PUBLIC_CHAT.md) dodaje osobny adapter polityki i rozsyłania BMSG oraz jedną wspólną niemutowalną ramkę na publikację. Offsety i logiczne budżety odbiorców pozostają niezależne; zachowano bramki źródła/stanu/prywatności i FIFO.

**Etap dostarczony w alpha-0.4.2:** [Chat Core](CHAT_CORE.md) dodaje osobny silnik wiadomości niezależny od protokołu oraz publiczne BMSG, z kopią dla nadawcy i /me. Czat prywatny/grupowy/feature/hub, moderacja i historia pozostają osobnymi etapami.

**Etap dostarczony w alpha-0.4.1:** [ADC MSG](ADC_MSG.md) dodaje kodek MSG z typowanymi polami PM/ME, sprawdzanym budowaniem komunikatów, ograniczoną serializacją i walidacją w maszynie stanów. Dostarczanie czatu i polityka rozmów pozostają kolejnymi etapami.

**Etap dostarczony w alpha-0.3.13:** [Statistics](STATISTICS.md) dodaje liczniki cyklu życia w czasie stałym, użytkowników online/szczyt i sumę logowań, atomowe statystyki transportu, pola chronionego API oraz metryki WebAdmin US/PL. Starsze etapy poniżej zachowują swój zakres historyczny.

**Etap dostarczony w alpha-0.3.12:** [Limits](LIMITS.md) dodaje konfigurowalne limity sesji/użytkowników wspólne dla ADC/ADCS, ograniczone limitem połączeń. SessionManager transakcyjnie sprawdza pojemność; LoginHub odrzuca pełny rejestr przed przygotowaniem powitania/listy przez ISTA 211 i własne IQUI. Rezerwacje closing liczą się aż do sprzątania. Starsze opisy zachowują zakres historyczny.

**Etap dostarczony w alpha-0.3.5:** [User Core](USER_CORE.md) dodaje typ Nickname sprawdzający UTF-8/NFC, wspólną walidację tekstu ADC/Users, samodzielnych kandydatów zmiany nicku i jawną projekcję ClientInfo/VerifiedIdentity. Users korzysta z neutralnego dc24h_text i istniejącego utf8proc. Własność/unikalność managera pozostają bez zmian. Starsze opisy dotyczą zakresu historycznego.

**Etap dostarczony w alpha-0.3.4:** [Session Manager](SESSION_MANAGER.md) posiada indeksy SID/CID/nick wraz z żywymi modelami. Odczyt const i zarządzane zmiany cyklu życia/User zachowują unikalność przy przyjęciu, zmianie nicku i sprzątaniu. LoginHub zachowuje protokół i kolejki. Starsze opisy dotyczą zakresu historycznych etapów.

**Etap dostarczony w alpha-0.3.3:** [User Core](USER_CORE.md) dodaje do Session publiczny model gościa i profilu, projekcję całego zwalidowanego INF oraz aktualizacje przez bramkę cyklu życia. Powstał bezpośrednio z main z Session Core; main łączy go teraz z wcześniej scalonym alpha-0.3.2 Session Manager. Starsze opisy zachowują zakres historyczny.

**Etap dostarczony w alpha-0.3.2:** [Session Manager](SESSION_MANAGER.md) jest centralnym właścicielem modeli wszystkich zarejestrowanych sesji; zapewnia limit, stabilny odczyt, liczenie faz i uporządkowane strony kopii. Obiekty protokołu pożyczają modele, a kolejki i indeksy publiczne pozostają w ADC. Starsze opisy zachowują zakres historyczny.


**Etap dostarczony w alpha-0.2.10:** [Bezpieczeństwo negocjacji](NEGOTIATION_SECURITY.md) dodaje limity oczekujących sesji, łączne budżety wejścia do gotowości i wspólne limity prób przed INF/Tiger. Opisy historyczne poniżej zachowują pierwotny zakres.

**Etap dostarczony w alpha-0.2.9:** [STA/QUI](ADC_STATUS.md) dodaje walidację semantyki statusów/rozłączeń, kontrolowany routing B/D/E/F, dokładniejsze błędy i ograniczone końcowe ISTA/własne IQUI. Opisy historyczne poniżej zachowują zachowanie pierwotnych wersji.

Opcjonalne API HTTP/1.1 udostępnia JSON przez lokalne gniazdo Unix w Linuksie. Obsługuje stan huba, sondy żywotności i gotowości oraz trasy administracyjne opisane niżej.

## Dostęp i konfiguracja

Każde żądanie wymaga zgodności efektywnego UID z UID usługi, sprawdzanej przez `SO_PEERCRED`, oraz nagłówka `Authorization: Bearer TOKEN`. Token to prywatny sekret usługi złożony z 64 znaków szesnastkowych. Porównanie używa `CRYPTO_memcmp`. Przechowuj plik tokena poza serwowanymi katalogami i wskaż go w konfiguracji API.

| Klucz INI `[api]` | Wartość domyślna / zasada |
| --- | --- |
| `enabled` | `off`; włączenie wymaga `socket` i `token_file` |
| `socket` | brak; ścieżka do 107 bajtów, ostatni element do 64 bajtów |
| `token_file` | brak; ścieżka względem katalogu INI |
| `max_connections` | 16; zakres 1..128 klientów API, niezależnie od ADC |
| `request_timeout` | 2 sekundy, zakres 1–30. Bezwzględny termin odbioru od chwili przyjęcia połączenia oraz osobny termin wysłania odpowiedzi. |

Ścieżki względne są rozwiązywane względem pliku INI. Katalog gniazda musi istnieć, należeć do UID usługi i mieć prywatne uprawnienia, zwykle 0700. API otwiera każdy element ścieżki przez zaufany katalog i odrzuca dowiązania symboliczne. Utrzymuje obok gniazda prywatny katalog stanu `.<nazwa-gniazda>.dc24h` i publikuje nasłuchujące gniazdo z uprawnieniami 0600. Obie nazwy wymagają lokalnego systemu plików z obsługą dowiązań twardych i atomowego przenoszenia bez nadpisywania.

Czytnik tokena wymaga zwykłego pliku z jednym dowiązaniem twardym, dostępnego wyłącznie dla UID usługi. Otwiera plik przez zaufane katalogi, ponownie sprawdza jego tożsamość i ścieżkę po odczycie oraz usuwa końcowe LF lub CRLF. Nieprawidłowy plik uniemożliwia start API. Bufory żądań mają stałą pojemność. Wątek zeruje zapisany token i bufory zawierające poświadczenia przy ich zwalnianiu.

Tryb wyłączony nie otwiera zasobów API ani nie czyta tokena. `--check-config` sprawdza ustawienia/kolizje ścieżek, ale nie czyta tokena, nie bada praw katalogu wykonawczego i nie tworzy gniazd. Sprawdzenie/migracja bazy również nie uruchamiają API. Błąd startu API daje kod 1 przed otwarciem portów ADC; błędna składnia/kolizje dają 2. Log nie może wskazywać tokena ani gniazda, także przez istniejące aliasy. Gniazdo nie może wskazywać konfiguracji, plików TLS, hasła/gniazda bazy, tokena i logu.

## Przykład lokalny

Przy pierwszej konfiguracji wykonaj te polecenia jako użytkownik uruchamiający dc24h.

```sh
install -d -m 0700 .runtime
install -m 0600 /dev/null .runtime/admin.token
openssl rand -hex 32 > .runtime/admin.token
```

W `config/dc24h.ini` zastąp istniejącą sekcję `[api]`, nie powtarzaj kluczy:

```ini
[api]
enabled = on
socket = ../.runtime/admin.sock
token_file = ../.runtime/admin.token
max_connections = 16
request_timeout = 2
```

Uruchom `./build/dc24h --config config/dc24h.ini`. Przekaż nagłówek curl przez stdin, aby token nie trafił do argumentów procesu:

```sh
{ printf 'Authorization: Bearer '; cat .runtime/admin.token; } |
  curl --silent --show-error --fail --unix-socket .runtime/admin.sock \
    --header @- http://localhost/api/v1/status
```

## Rotacja tokena Bearer

Utwórz prywatny plik tymczasowy w katalogu tokena i atomowo zastąp skonfigurowany plik.

```sh
(
  umask 077
  next=$(mktemp .runtime/.admin-token.XXXXXX) || exit 1
  trap 'rm -f -- "$next"' EXIT
  openssl rand -hex 32 > "$next" && mv -fT -- "$next" .runtime/admin.token
)
```

Podczas normalnej pracy wątek sprawdza plik raz na sekundę. Po odczycie poprawnego zamiennika odrzuca stary token przy kolejnych żądaniach. Gdy plik zniknie lub weryfikacja się nie powiedzie, API zwraca HTTP 401 do czasu udostępnienia prawidłowego pliku. Hub nadal obsługuje ADC i ADCS. Klienci, którzy zapamiętują token przy starcie, na przykład lokalny adapter Vite, muszą odświeżyć poświadczenia. Rotuj plik pod ścieżką ustawioną wcześniej w konfiguracji.

## Wersjonowane endpointy

Wszystkie trasy wymagają uwierzytelnienia. Klucze JSON i błędy protokołu pozostają EN/US niezależnie od języka operatora.

| Metoda / ścieżka | Wynik |
| --- | --- |
| `GET /api/v1/health` | 200 `{"status":"ok"}`: wątek API obsługuje żądanie; nie jest to test bazy ani pełnej gotowości ADC |
| `GET /api/v1/ready` | 200 `{"status":"ready"}` tylko gdy Core działa i wszystkie skonfigurowane nasłuchy ADC/ADCS są zarejestrowane w `epoll`; w przeciwnym razie 503 `{"error":"not_ready"}`. To **gotowość transportu**, a nie kontrola bieżącego SQL, zalogowanych użytkowników ani wydajności. |
| `GET /api/v1/status` | 200: ograniczony zestaw danych poniżej |
| `GET /api/v1/hub/name` | 200 z publiczną nazwą huba i polem `editable` |
| `POST /api/v1/hub/name` | 200 z zapisaną nazwą, jeśli skonfigurowano `[hub] profile_file` lub `name_file` |
| `GET /api/v1/hub/profile` | 200 z polami `name`, `description`, `topic`, `bot_nickname`, `bot_description`, `send_user_info` i `editable` |
| `POST /api/v1/hub/profile` | 200 z zapisanym profilem, jeśli skonfigurowano `[hub] profile_file` |
| `GET /api/v1/hub/share-limits` | 200 z globalnymi limitami udziału i limitami każdej rangi |
| `POST /api/v1/hub/share-limits` | 200 z zapisanymi limitami, jeśli skonfigurowano `[hub] profile_file` |
| `GET /api/v1/hub/user-limits` | 200 z globalnym limitem użytkowników i limitami każdej rangi |
| `POST /api/v1/hub/user-limits` | 200 z zapisanymi limitami, jeśli skonfigurowano `[hub] profile_file` |
| `GET /api/v1/hublist` | 200 z ustawieniami katalogów i wynikiem ostatniej próby rejestracji |
| `POST /api/v1/hublist` | 200 z zapisanymi ustawieniami, jeśli skonfigurowano `[hublist] settings_file` |
| `POST /api/v1/hublist/entry` | 200 z ustawieniami po zapisie jednej numerowanej pozycji |
| `POST /api/v1/hublist/limit` | 200 z ustawieniami po zmianie liczby pozycji |

Podczas pauzy przyjmowania, zamykania i restartu huba `/api/v1/ready` zwraca 503. Do chwili zamknięcia gniazda API huba odpowiada 503 z `{"error":"shutting_down"}` na nowe uwierzytelnione żądania zapisu.

`network.listeners_started` potwierdza zakończony start i pozostaje prawdą, gdy gniazda są związane podczas pauzy. `network.accepting` wymaga rejestracji wszystkich nasłuchów. `network.accept_cooldown` sygnalizuje zaplanowaną ponowną próbę, a `network.accept_pauses` zlicza wejścia w pauzę. `network.connection_capacity_available` oznacza wolne miejsce w globalnym limicie połączeń i sesji. Pola są odczytywane niezależnie od aktywności połączeń.

Build 54 zwraca w `monitoring` ciągi dziesiętne `tracked_ips`, `tracked_ipv6_64` i `tracked_ipv6_48` oraz `history_rejected`, `accept_rate_pauses`, `tls_rate_rejected`, `input_rate_closed` i `parser_work_closed`. Zajętość obejmuje wpisy aktywne oraz nieaktywne z zachowaną historią. Limit każdej tablicy to 65 536. Pauzy tempa są częścią `network.accept_pauses`.

```json
{
  "api_version": "v1",
  "server": {"product_id": "dc24h", "name": "dc24h.eu", "version": "0.9.20-rc.1+build.29", "hub_name": "Polska", "hub_name_editable": true, "hub_description": "Direct Connect", "hub_topic": "Rozmowy", "hub_profile_editable": true, "core_running": true, "uptime_seconds": 3},
  "network": {"active_connections": 0, "accepted_connections": 1, "adc_frames": 1, "adcs_handshakes": 0, "security_rejected": 0, "security_closed": 0, "rejected_connections": 0, "closed_connections": 1, "received_bytes": 20, "sent_bytes": 32, "peak_connections": 1, "listeners_started": true, "accepting": true, "accept_cooldown": false, "connection_capacity_available": true, "accept_pauses": 0},
  "users": {"online": 0, "peak_online": 0, "successful_logins": 0},
  "database": {"enabled": false}
}
```

Opcjonalny obiekt `chat_configuration` w `/api/v1/status` opisuje ustawienia zastosowane w migawce reaktora. `max_text_bytes` jest liczbą całkowitą. Pola `public_enabled`, `private_enabled`, `actions_enabled`, `welcome_enabled` i `motd_enabled` mają wartości logiczne. `anti_flood` zawiera cztery liczbowe klucze budżetów z `[chat]` lub `null`, gdy limiter jest wyłączony. [Konfiguracja czatu](CHAT_CONFIGURATION.md)

Lokalne API Unix przyjmuje `application/x-www-form-urlencoded` z polem `name` przy zmianie nazwy lub ze wszystkimi trzema polami przy zmianie profilu. Nazwa może mieć do 64 bajtów UTF-8. Pola `description` i `topic` przyjmują po 256 bajtów UTF-8 w jednym wierszu i mogą zostać puste. Hub zapisuje i rozsyła zmianę połączonym klientom ADC i ADCS.

WebAdmin etapu IV wysyła `POST /stage4/v1/admin` z operacją `hub.profile.set` i trzema polami profilu. Operacja `hub.name.set` przyjmuje pole `name`. Obie wymagają sesji WebAdmina, tokena CSRF i uprawnienia do konfiguracji.

Do zapisu profilu można dołączyć jednocześnie `bot_nickname` i `bot_description` w obu interfejsach API. Pola zapisują się w `[hub] profile_file` i są dostępne w obiekcie `server` odpowiedzi statusu.

Nick bota może mieć do 256 bajtów UTF-8. Nazwy i opisy muszą zachować formę NFC po połączeniu z nazwą pola ADC (`NI` lub `DE`). Błędne wartości są odrzucane przed zapisem profilu.

Oba interfejsy API profilu przyjmują też opcjonalne pole `send_user_info` obok `name`, `description` i `topic`. Wartość tekstowa `"0"` wyłącza prywatną wiadomość po zalogowaniu, a `"1"` ją włącza. API zwraca zapisaną wartość jako liczbę w `send_user_info` oraz w `server.hub_send_user_info` odpowiedzi statusu. Pominięcie pola zachowuje zapisaną wartość.

Limit udziału zapisuje się formularzem z polami `scope`, `min_share` i `max_share`. Zakres to `global` lub klucz rangi. Odczyt zwraca bajty jako ciągi dziesiętne w `limits` i dostępność zapisu w `editable`. Te same granice udostępnia `server.share_limits` w statusie. Panel wysyła `hub.share.set` do `POST /stage4/v1/admin` z granicami w bajtach i tokenem CSRF. Zapis wymaga `configuration.manage`. Odpowiedź 400 `invalid_share_limits` oznacza nieprawidłową wartość lub sprzeczne granice.

Limit liczby użytkowników zapisuje się formularzem z polami `scope` i `max_users`. Zakres to `global` lub klucz rangi. Pole `max_users` przyjmuje ciąg dziesiętny albo `default`, które usuwa wpis tego zakresu z profilu. Wartość `0` dla rangi zapisuje wyłączenie jej dodatkowego limitu. Panel wysyła `hub.users.set` z tokenem CSRF. Zapis wymaga `configuration.manage`.

Opcjonalne pole `expected_override` przyjmuje poprzednią zapisaną wartość albo `default`, jeśli w danym zakresie nie było nadpisania. Odpowiedź 409 `stale` informuje o zmianie tego zakresu od odczytu. Odczyt i zapis udostępniają wartości z INI i opcji startowych w `configuration.defaults`. Pole `configuration.global_cli_ceiling` informuje, czy `--max-users` stanowi górny pułap. Te same dane są dostępne w statusie pod `server.user_limit_configuration`.

W `limits` API zwraca wartości wybrane z konfiguracji i profilu z uwzględnieniem `--max-users`. `overrides` zawiera surowe wartości zapisane w profilu, a `editable` określa dostępność zapisu. Status udostępnia te ustawienia w `server.user_limits` i `server.user_limit_overrides`. W `user_capacity` status zwraca migawkę reaktora z polami `sessions`, `global` i `roles`. Każdy zakres ma całkowite `maximum`, `reserved` i `available`. Dostępność rangi uwzględnia wolne miejsca wspólne. Po obniżeniu limitu `reserved` może przejściowo przekraczać `maximum` i wtedy `available` wynosi `0`. [Limity](LIMITS.md)

Odczyt i zapis limitów zwracają `revision` jako ciąg dziesiętny. Status udostępnia ostatnią utrwaloną wersję w `server.user_limit_revision` i wersję odczytaną przez reaktor w `user_capacity.applied_revision`. Obie wersje zaczynają się od zera przy uruchomieniu, a zmiana niezwiązana z limitami ich nie zwiększa.

`user_capacity.denials` udostępnia liczniki `connections`, `sessions`, `global`, `role_changes`, `welcome_output` oraz `roles` z siedmioma kluczami rang. Każdy licznik ma `total` od uruchomienia i `last_minute` z bieżącej sekundy oraz 59 poprzednich. Obie wartości są ciągami dziesiętnymi. Gdy wyczerpią się jednocześnie limit wspólny i limit rangi, rośnie licznik `global`. Przy równych limitach połączeń i sesji rośnie licznik `connections`. `role_changes` liczy odrzucone przeniesienia do pełnej rangi, a `welcome_output` odmowy z powodu rozmiaru listy powitalnej.

`user_capacity.pressure` zawiera próg `threshold_percent` równy 90 oraz łączny czas od uruchomienia z zajętością co najmniej na tym poziomie. `sessions_seconds` i `global_seconds` podają pełne sekundy jako ciągi dziesiętne. Każdy przedział czasu jest rozliczany względem obowiązującego w nim limitu.

`user_capacity.output` podaje limit kolejki na sesję w `per_client_bytes`, wspólny budżet w `total_bytes` i aktualną liczbę bajtów w kolejkach w `queued_bytes`. Współdzielona ramka liczy się do kolejki każdego odbiorcy.

Operacja `certificates.status` zwraca domenę, źródło i katalog certyfikatu osobno dla `hub` i `webadmin`. Owner zapisuje wybór przez `certificates.set` z polami `target`, `mode` i `directory`. W trybie `letsencrypt` podaj katalog Certbota. W trybie `custom` pozostaw pole `directory` puste, aby użyć plików z katalogu przygotowania danej usługi. Zmiana działa po restarcie lub przeładowaniu odpowiedniej usługi.

Zapis przez lokalne API katalogów przyjmuje formularz z polami `enabled`, `ping_enabled`, `register_on_startup`, `registration_interval`, `address`, `website`, `network`, `owner`, `targets` i `published`. Przełączniki używają `on` lub `off`, a listy adresów i pól są oddzielane spacjami. WebAdmin używa operacji `hublist.status` do odczytu i `hublist.set` do zapisu z tymi polami. Zapis wymaga konta Ownera i tokena CSRF. Zmiany są stosowane na żywo.

Build 35 zwraca `max_entries` i tablicę `entries` o tej długości. Wolna pozycja ma wartość `null`. Zapisana pozycja zawiera `address`, liczbowy `port` lub `null` oraz kompletny URL `target` lub `null`. Lista `targets` zawiera kompletne URL w kolejności pozycji. Zbiorczy zapis przez `targets` przyjmuje do 1024 bajtów.

`POST /api/v1/hublist/entry` przyjmuje w formularzu `action` (`add` lub `del`), `slot` (od 1 do aktualnego limitu), `field` (`entry`, `address` lub `port`) i `value`. Dla `field=entry` podaj pustą wartość. Usunięcie adresu lub portu wymaga podania zapisanej wartości i zwraca 409, gdy pole ma już inną wartość. Stage IV wysyła te same pola jako ciągi znaków wraz z `operation=hublist.entry` do `POST /stage4/v1/admin`.

`POST /api/v1/hublist/limit` przyjmuje pole formularza `max_entries` z wartością od 1 do 50. Stage IV używa operacji `hublist.limit.set` z wartością `max_entries` jako tekstem. Obniżenie limitu zwraca 409 `hublist_limit_in_use`, gdy zajęta jest pozycja o wyższym numerze. Operacja `hublist.settings.set` zapisuje dane publikowane niezależnie od pozycji. [Polecenia huba](HUB_COMMANDS.md#numerowane-pozycje-rejestracji)

Wyślij `{"operation":"session.idle.get"}` lub `{"operation":"session.idle.set","seconds":"1800"}` do `POST /stage4/v1/admin` z aktywną sesją i jej tokenem CSRF. Obie operacje wymagają uprawnienia `configuration.manage` i zwracają liczbę całkowitą w `data.seconds`. Prywatne API kont etapu IV przyjmuje te same operacje pod `POST /api/v1/stage4/admin` w polach formularza ze zweryfikowanym skrótem sesji. Zakres wynosi od 1 do 43 200 sekund (12 godzin), domyślnie 1800 sekund.

Operacje `hub.language.get` i `hub.language.set` pod tym samym publicznym adresem odczytują i ustawiają język komunikatów huba. Przy zapisie pole `code` zawiera dwuliterowy kod pakietu pisany małymi literami. Obie operacje wymagają uprawnienia `configuration.manage` i zwracają pola `code`, `available` i `editable` w `data`. Prywatna ścieżka działającego huba `POST /api/v1/stage4/hub/language` przyjmuje tę samą operację i skrót sesji. [Polecenia huba](HUB_COMMANDS.md#język-huba)

alpha-0.8.11 dodaje obiekt `dashboard` w tej samej odpowiedzi. Stałe pola i strona WebAdmin są opisane w [Panelu WebAdmin](WEBADMIN_DASHBOARD.md). Powyższy przykład JSON ma kształt alpha-0.4.4 i nie wymienia późniejszych obiektów.

alpha-0.8.12 dodaje `GET /api/v1/users` chronione tokenem bearer. Schemat 1 wymienia co najwyżej 64 gotowe sesje. Pola i strona WebAdmin są opisane w [Użytkownikach WebAdmin](WEBADMIN_USERS.md). Status i health pozostają bez zmian i nadal nie zawierają nicków.

alpha-0.8.13 dodaje konserwacyjne `GET /api/v1/management`. Każdy żywy grant może odczytać, które obszary kont, ról i banów ten grant dopuszcza. Strona i pola są opisane w [Zarządzaniu WebAdmin](WEBADMIN_MANAGEMENT.md). Proces huba nie publikuje tej trasy. Powyższy przykład statusu alpha-0.4.4 pozostaje bez zmian.

alpha-0.8.14 nie dodaje trasy C++. Odwrotne proxy Apache przekazuje dozwoloną powierzchnię `/admin-api/v1` do istniejącego adaptera loopback. Powyższy przykład JSON statusu pozostaje bez zmian. Zobacz [proxy HTTPS Apache2](APACHE2_PROXY.md).

alpha-0.8.15 nie dodaje pola statusu. Dowód utrzymaniowy dodaje `session` i `csrf` obok istniejącego grantu. Pozostałe zapisy utrzymaniowe wymagają tych wartości na tym samym slocie w pamięci. Każda sesja przyjmuje 24 żądania w ciągu 10 sekund. Status i health nadal wymagają tylko bearer. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Sesje bezpieczeństwa](SECURITY_SESSIONS.md).

alpha-0.9.1 nie dodaje trasy ani pola statusu. Model zagrożeń opisuje istniejące granice bearer, grantu i gniazda. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Model zagrożeń](THREAT_MODEL.md).

alpha-0.9.2 nie dodaje trasy ani pola statusu. Walidacja parsera i kontrola protokołu zostają w hubie. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Bezpieczeństwo ADC](ADC_SECURITY.md).

alpha-0.9.3 nie dodaje trasy ani pola statusu. Kolejka TCP, limity buforów jądra i TCP user timeout zostają w hubie. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Bezpieczeństwo sieci](NETWORK_SECURITY.md).

alpha-0.9.4 nie dodaje trasy ani pola statusu. Budżet INF gotowej sesji zostaje w hubie. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Limity ruchu](TRAFFIC_LIMITS.md).

alpha-0.9.7 nie dodaje trasy ani pola statusu. Odczyty utrzymaniowe wymagają teraz tego samego identyfikatora sesji i sekretu CSRF co zapisy. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Bezpieczeństwo API](API_SECURITY.md).

alpha-0.9.6 nie dodaje trasy ani pola statusu. Rozdzielenie haseł konta i zapieczętowane odszyfrowanie GPA/PAS zostają w hubie. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Bezpieczeństwo konta](ACCOUNT_SECURITY.md).

alpha-0.9.5 nie dodaje trasy ani pola statusu. Polityka liścia i szyfrów ADCS zostaje w hubie. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Bezpieczeństwo TLS](TLS_SECURITY.md).

beta-0.1 nie dodaje trasy ani pola statusu. Zgłaszany napis wersji to `beta-0.1`. WebAdmin przyjmuje tę formę beta i dotychczasową formę alpha. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Linia beta](BETA.md).

beta-0.1.1 nie dodaje pola statusu. Rozszerza `GET /api/v1/management` do schematu 2 i dodaje `POST /api/v1/management/authorize`. Dozwolona operacja zwraca `not_implemented`. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Fundament zarządzania](MANAGEMENT_FOUNDATION.md).

alpha-0.9.17 nie dodaje trasy ani pola statusu. Audyt zależności działa tylko w swoim teście. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Zależności](DEPENDENCIES.md).

alpha-0.9.16 nie dodaje trasy ani pola statusu. Próba przeciążenia działa tylko w swoim teście jednostkowym. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Testy przeciążenia](STRESS.md).

alpha-0.9.15 nie dodaje trasy ani pola statusu. Tryby sanitizerów są opcjami budowania. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Bezpieczeństwo pamięci](MEMORY_SAFETY.md).

alpha-0.9.14 nie dodaje trasy ani pola statusu. Ramki routingu i lista powitalna zachowują te same bajty protokołu. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Optymalizacja](OPTIMIZATION.md).

alpha-0.9.13 nie dodaje trasy ani pola statusu. Profil działa tylko w swoim teście jednostkowym. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Profilowanie](PROFILING.md).

alpha-0.9.12 nie dodaje trasy ani pola statusu. Pomiar działa tylko w swoim teście jednostkowym. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Pomiary](BENCHMARK.md).

alpha-0.9.11 dodaje obiekt `monitoring` w tej samej odpowiedzi statusu. To jedna próbka procesu oraz liczniki sesji i opóźnień. Health pozostaje `{"status":"ok"}`. Powyższy przykład JSON pozostaje bez zmian. Zobacz [Monitorowanie](MONITORING.md).

Liczniki transportu, sesji i wykorzystania limitów pochodzą z jednej próbki reaktora. Pomiary procesu i bazy mają własne czasy odczytu. `core_running` podaje tylko stan Core, nie pełne logowanie/gotowość ADC. Uptime pochodzi z zegara monotonicznego od przygotowania transportu/API po opcjonalnym połączeniu bazy; nie jest wiekiem procesu według zegara ściennego. `database.enabled` opisuje konfigurację startową. W hubie z włączoną MariaDB pole `database.reachable` zwraca ostatni wynik sprawdzenia dostępności przez wątek bazy. Pole `database.checked_unix_ms` podaje czas zakończenia tej próby w milisekundach od epoki Unix. Żądania nie wykonują SQL. API nie zwraca adresów klientów, nicków, ramek, ścieżek, sekretów ani ustawień administracyjnych. Nieznane ścieżki (również query string) dają 404 po autoryzacji; inne metody dają 405 i `Allow: GET`. HEAD jest nieobsługiwane (405), bez treści odpowiedzi.

Obiekty `database.ban_scheduler` i `database.account_refresh` pojawiają się po
pierwszej ukończonej próbie danego wątku. Pola `healthy` i `checked_unix_ms`
podają wynik i czas ostatniej próby. Pole `last_success_unix_ms` pojawia się
po pierwszym sukcesie i zachowuje jego czas przy kolejnych awariach. Czasy
pochodzą z zegara systemowego i są podane w milisekundach od epoki Unix.
Gdy harmonogram ma zadania do wykonania, a operacja moderacji trzyma blokadę,
pole `database.ban_scheduler_blocked_since_unix_ms` podaje czas pierwszego
odłożenia próby. Pole `database.ban_scheduler_blocked_for_ms` podaje czas
oczekiwania zmierzony zegarem monotonicznym. Oba pola znikają po kolejnej
ukończonej próbie, również gdy przetwarzanie zwróci błąd. Odświeżanie kont
pojawia się przy włączonym uwierzytelnianiu ADC.

Na Linuksie i Windows `observation.observed_unix_ms` wskazuje czas ostatniego odczytu liczników w reaktorze huba. Pole `observation` pojawia się po pierwszym odczycie reaktora. Adaptery Local i Remote WebAdmin korzystają w pierwszej kolejności z pola `observation_age_ms`, mierzonego zegarem monotonicznym huba. W przypadku starszego API v1 obliczają wiek na podstawie zegara systemowego i traktują próbkę wyprzedzającą ten zegar o maksymalnie 100 ms jako próbkę o wieku 0 ms. Lokalny WebAdmin oznacza próbki co najmniej 15-sekundowe jako historyczne. Remote WebAdmin dopuszcza próbki w wieku do 10 sekund.

Opcjonalne pole `server.instance_id` w prywatnym statusie zawiera 32 znaki z zakresów `0–9` i `a–f`. Wartość zmienia się przy każdym uruchomieniu huba, również podczas restartu wewnątrz tego samego procesu. Lokalny WebAdmin rozpoczyna nową historię wykresów po zmianie identyfikatora, nawet gdy czas działania i liczniki wzrosły względem poprzedniej próbki. Starsze huby mogą pominąć to pole. Wtedy panel nadal używa czasu działania i liczników do wykrywania resetów. Podsumowanie Remote WebAdmin i eksport statusu pomijają identyfikator.

`observation_uptime_ms` podaje czas monotoniczny od uruchomienia huba do pobrania próbki przez reaktor. Lokalny adapter udostępnia tę opcjonalną wartość jako `observation.uptime_ms`. Monitoring wyszukiwania używa jej do pomiaru odstępu między próbkami.

Brak/błędne uwierzytelnienie daje 401 i `WWW-Authenticate: Bearer realm="dc24h-admin"` przed sprawdzeniem trasy/metody. Błędy to stały JSON: `{"error":"unauthorized"}`, `not_found`, `method_not_allowed`, `bad_request`, `headers_too_large`; bez danych wejściowych i treści wyjątków. Długość/format tokena nie są tajne; nie deklarujemy ochrony przed brute force ze strony procesów już działających jako UID usługi.

## Podzbiór HTTP i ograniczenia zasobów

Parser przyrostowo sprawdza ramkowanie HTTP/1.1, ścieżki origin-form i zakończenia CRLF. Wymaga jednego nagłówka Host z nazwą, adresem IPv4 lub literałem IP w nawiasach kwadratowych oraz opcjonalnym portem liczbowym do 65535. Odrzuca duplikaty nagłówków, składane wiersze, znaki sterujące, bajty spoza ASCII, Transfer-Encoding, Expect, Upgrade oraz odebrane bajty po końcu żądania. Limity to 8192 bajty żądania, 32 nagłówki i 1024 bajty pierwszego wiersza. Usługa utrzymaniowa i wybrane trasy POST huba przyjmują ograniczone formularze URL-encoded z dokładnym Content-Length. Pozostałe żądania mogą pominąć długość lub podać `0`. Połączenie obsługuje najwyżej jedno żądanie.

Nieblokujący nasłuch używa limitu 64 przyjęć z kolejki na sekundę z początkowym zapasem 128. Przy niedoborze zasobów wstrzymuje przyjmowanie, a pętla poll nadal obsługuje istniejących klientów. Połączenia oczekujące na uwierzytelnienie Bearer zajmują najwyżej połowę skonfigurowanych slotów, po zaokrągleniu w dół, z minimum jednego. Mają 500 ms na nagłówki w czasie, w którym wątek może je odczytywać. Czas obsługi innego uwierzytelnionego żądania wlicza się do bezwzględnego limitu całego żądania. Gdy brakuje miejsca, nowe połączenie z tego samego UID może zastąpić najstarszego nieuwierzytelnionego klienta. Odmowa z powodu UID lub braku miejsca zamyka połączenie.

## Własność, zatrzymywanie i błędy

`api::Server` odczytuje poświadczenie w konstruktorze i przypisuje gniazdo przy jednorazowym wywołaniu `start()`. Blokuje prywatny katalog stanu i przypina inode gniazda. Dowiązanie twarde w tym katalogu pozwala kolejnej instancji potwierdzić własność gniazda i odzyskać je po SIGKILL. Aktywne lub nierozpoznane gniazdo blokuje start API. Normalne zatrzymanie dołącza wątek i usuwa jego gniazdo. Gniazdo pozostawione przez Build 55 lub wcześniejszą wersję wymaga weryfikacji i usunięcia przez operatora przed startem API.

Awaria wątku w trakcie pracy wprowadza API huba w stan ograniczonej dostępności. Wątek zamyka nasłuch i klientów oraz ponawia start z opóźnieniem rosnącym do pięciu sekund. Core nadal obsługuje ADC i ADCS. Samodzielna usługa utrzymania kont kończy pracę po błędzie krytycznym wątku, co pozwala nadzorcy ją uruchomić ponownie. Hub zapisuje zdarzenia `api_degraded` i `api_recovered` bez danych żądań lub poświadczeń. Uwierzytelniona odpowiedź statusu zawiera liczniki `api_security` dotyczące pauz przyjmowania, odmów, terminów nagłówków, odzyskiwania workera i przeładowań tokena. Granicę zaufania stanowią UID usługi i jego prywatne katalogi wykonawcze.

Źródła: [RFC 9112 — ramkowanie HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112.html), [RFC 9110 — semantyka HTTP](https://www.rfc-editor.org/rfc/rfc9110.html), [gniazda Unix i poświadczenia procesów w Linux](https://man7.org/linux/man-pages/man7/unix.7.html).

## Wewnętrzne C++ w alpha-0.1.5

Nagłówek `dc24h/core/server.hpp`:

- `Server(logging::Logger&, network::TcpServer* = nullptr)` — Core z opcjonalnym
  transportem. Logger i wskazany Network muszą żyć dłużej niż Core.
- `run()` — blokujący, jednorazowy start. Bez transportu czeka na zmiennej
  warunkowej; z transportem wykonuje jego pętlę. Wyjątek Network ustawia
  `stopped` i jest przekazywany do wywołującego.
- `request_stop()` — bezpieczne współbieżnie, idempotentne żądanie stop,
  przekazywane również do Network. Żądanie przed startem jest zapamiętywane.
- `state()` — spójny odczyt `created`, `running`, `stopping` lub `stopped`.

Nagłówek `dc24h/network/tcp_server.hpp`:

- `Endpoint { address, port }`, `parse_endpoint(string_view)` — numeryczne
  IPv4:port / [IPv6]:port, walidacja przez `inet_pton` i `from_chars`.
- `Options { listeners, tls_listeners, tls_certificate, tls_private_key, max_connections, idle_timeout }` — konfiguracja TCP;
  konstruktor sprawdza zakresy, bez otwierania portów.
- `TcpServer(Logger&, Options = {})` — tworzy deskryptor budzenia `eventfd`.
- `run()` — jednorazowo otwiera listenery, obsługuje klientów i zamyka gniazda
  przy stopie/błędzie. Drugie wywołanie rzuca `logic_error`.
- `request_stop() noexcept` — atomowa flaga i nieblokujące budzenie; bezpieczne
  współbieżnie, również przed `run()`.
- `statistics()` — ostatnia kompletna próbka reaktora oraz bieżący stan
  nasłuchu i wątku odświeżania blokad.

Właściciel dołącza wątek `run()` i wszystkich wywołujących `request_stop()` przed
zniszczeniem obiektów. Destruktor nie zastępuje stop/join. Gniazda TCP należą
wyłącznie do wątku pętli; `request_stop()` nie zamyka ich z innego wątku.
Transport nie udostępnia jeszcze callbacków wiadomości ani zapisu do klienta.

`TerminationSignals` jest adapterem procesu dla Linux; ustawienie maski należy
wykonać w głównym wątku przed utworzeniem innych wątków.

## Parser ADC

Nagłówek `dc24h/adc/parser.hpp` udostępnia `Message`, `MessageType`, `Command`,
`FeatureSelector`, `ParseError`, wariant `ParseResult`, `parse_line`,
`recognize_command` oraz `StreamDecoder` z `feed`, `finish` i `buffered_bytes`.
Szczegółowy kontrakt, zasady własności, limity i semantyka błędów:
[ADC_PROTOCOL.md](ADC_PROTOCOL.md). Dekoder jest jednowątkowy; niezależne
instancje oraz `parse_line` można używać równolegle.

## Plan WebAdmin

Dalsze operacje administracyjne i integracja Apache wymagają kontroli ról oraz rejestru audytowego.

## ADCS i języki

`adcs::Context` posiada kontekst TLS. `adcs::Connection` wymaga, by fd i kontekst żyły dłużej niż sesja. `handshake()` i `receive()` zwracają complete/want_read/want_write/closed/error wraz z liczbą bajtów. `pending()` zgłasza odszyfrowane dane w buforze. Pętla odpowiada za gotowość gniazda i obsługę SIGPIPE. Brak API zapisu. `Logger(Language = us)` i `i18n::parse_language/translate/help` dostarczają komunikaty US/PL.

## Konfiguracja i logger

`configuration::Settings` zawiera opcje sieci/loggera/bazy/API i pochodzenie (`source_file`, `implicit_plain_listener`). `load_file` parsuje składnię i pojedyncze pola; zależności sprawdza osobne `validate(Settings)` po nadpisaniach. `parse_arguments(argc, argv)` wczytuje plik, stosuje CLI i waliduje; `CommandLine` dodaje flagi check/help/version. `logging::Options` ma level, file_path (puste = stderr), language i connections. `Logger(Options = {})` otwiera plik w konstruktorze; pozostaje też `Logger(Language)`. Obiekt jest niekopiowalny i musi żyć dłużej niż wywołujący. Brak API zmiany ustawień/reload.

## Logger — alpha-0.1.6

`Level` ma info/warning/error/off. `info`, `warning`, `error` przyjmują niesekretny tekst wewnętrzny i nie rzucają. `connection(ConnectionEvent, uint64_t id, bool secure)` dopuszcza tylko enum zdarzeń, bez dowolnej treści. `connection_enabled()` sprawdza niezmienną flagę i próg INFO. Mutex chroni wspólny limit 64 wpisów w sekundowym oknie i osobne liczniki ograniczeń. `sink_snapshot()` zwraca stan wyjść i liczniki dla połączeń, bezpieczeństwa oraz czatu. Logger próbuje raportować pominięcia po upływie okna i podczas zamykania. Kolejność Options: level, file_path, language, connections; wcześniejsze inicjalizacje pozostają zgodne. Szczegóły: [LOGGING.md](LOGGING.md).

## Security — alpha-0.1.7

`security::validate` sprawdza limity transportu w `network::Options::security`. Reaktor jest właścicielem `PeerLimiter` i przekazuje kanoniczny adres jądra oraz bajty prefiksu dla natywnego IPv6. `admit` rezerwuje aktywne i oczekujące miejsce. `cancel_admission` cofa nieudaną inicjalizację, a `release` zwalnia zapisane miejsce po rozłączeniu. `FrameLimiter` i `TokenBucket` przyjmują czasy monotoniczne. Zajętość tablic adresów i prefiksów jest dostępna w `network::Statistics::transport_security`. [Bezpieczeństwo transportu](SECURITY.md)

## Podstawa WebAdmin — alpha-0.1.10

Panel React tylko do odczytu i opcjonalny lokalny adapter Vite tego samego UID są dostępne: [WEBADMIN.md](WEBADMIN.md). Kontrakt i uprawnienia prywatnego API C++ nie zmieniają się. Statyczny Apache nie zapewnia uwierzytelnionej bramy API.

Od alpha-0.2.2 `Message::positional_count` określa układ argumentów BASE (nieznane komendy pozostają nieinterpretowane). `parse_named_parameter` zwraca pożyczone widoki nazwy/wartości; `parse_integer` opcjonalne signed 64-bit. Dotychczasowe parse_line/StreamDecoder odrzucają teraz błędną składnię argumentów BASE; szczegóły opisuje [kontrakt parsera](ADC_PROTOCOL.md).

## API stanów ADC — alpha-0.2.3

`dc24h/adc/state.hpp` udostępnia `ConnectionStateMachine`, `ConnectionState`, `Direction`, `IdentityMode`, `StateError` i `StateResult`. Metody `observe`, `keepalive`, `approve_protocol`, `approve_identity`, `approve_password` i terminalne `disconnect` opisuje [ADC_STATE.md](ADC_STATE.md). Wyniki zawierają stałe kategorie błędów, bez danych klienta. To API modułu C++; brak nowych tras/liczników HTTP i egzekwowania sesji w transporcie.

## API negocjacji SUP — alpha-0.2.4

`dc24h/adc/sup.hpp` udostępnia SupportPolicy, SupportNegotiation, SessionHash, SupportError i ProtocolConnection. Adapter zwraca opcjonalny `variant<StateError, SupportError>`; odrzucenie zachowuje stan/funkcje. Udostępnia wyłącznie stałe metadane negocjacji i nie daje ręcznego zatwierdzenia protokołu. Odpowiedzi Message/string posiadają własne dane. Brak zmian tras HTTP i schematu/liczników. [ADC_SUP.md](ADC_SUP.md) opisuje czasy życia, limity, błędy i przyszłą integrację transportu.

## API SID — alpha-0.2.5

`adc/sid.hpp` udostępnia parsowanie/kodowanie wartości Sid, SidPool i przenoszalny SidLease. `adc/sid_session.hpp` łączy własność puli z funkcjami/stanem w SidSession; zwraca opcjonalny `variant<StateError, SupportError, SidError>`. Zatwierdzić można wyłącznie zarezerwowany SID. Przygotowanie/kodowanie nie zmienia fazy; obserwacja ukończonego wysłania tak. Liczniki puli należą do reaktora, nie telemetrii HTTP. Brak zmian tras/schematu HTTP. [ADC_SID.md](ADC_SID.md) opisuje czas życia, pojemność i kolejność zwalniania.

## API INF — alpha-0.2.6

`adc/identity_hash.hpp` udostępnia Tiger/192 i kanoniczne base32 39-znakowe. `adc/inf.hpp` dodaje InfValidator, ClientInfo tylko do odczytu i ClientSession. Snapshot udostępnia opcjonalne pożyczone widoki pól, sprawdzone liczby i własny publiczny Message BINF bez PD. `observe` zwraca opcjonalny `variant<StateError, SupportError, SidError, InfError>`; błąd zachowuje stan/metadane/rezerwacje. Zatwierdzenie tożsamości wymaga poprawnego INF, ale nadal deleguje rejestr/dopuszczenie i decyzje kont. Trasy/schemat/liczniki HTTP są bez zmian. Zobacz [ADC_INF.md](ADC_INF.md).

## API CID/PID — alpha-0.2.7

`adc/tiger_identity.hpp` udostępnia TigerCid::parse/text/bytes i verify_tiger_identity(cid, pid, hash), zwracający variant<VerifiedIdentity, IdentityError>. Zachowany jest tylko publiczny CID. `ClientInfo::identity()` daje opcjonalną własną kopię wyniku. `decode_tiger_base32` i `tiger192_into` zapisują 24-bajtowy bufor właściciela i czyszczą go po błędzie; stare funkcje optional pozostają zgodne. Końcowe porównanie używa CRYPTO_memcmp. Brak zmian tras/schematu HTTP i API uwierzytelniania. Zobacz [ADC_IDENTITY.md](ADC_IDENTITY.md).


## alpha-0.2.8

Schemat API v1 bez zmian. active_connections liczy gniazda, adc_frames składnię; żaden nie liczy zalogowanych użytkowników. Gotowość gościa to stan reaktora i opcjonalne logi. Zobacz [ADC_LOGIN.md](ADC_LOGIN.md).

Bieżące dodatkowe pola statusu, próbkowanie i zgodność: [Statistics](STATISTICS.md).
