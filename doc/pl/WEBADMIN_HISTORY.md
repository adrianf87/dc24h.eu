# WebAdmin — alpha-0.4.12 (archiwum)

[Aktualna instrukcja WebAdmin](WEBADMIN.md)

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

**Aktualny etap — alpha-0.6.13:** [Konfiguracja transferów](TRANSFER_CONFIGURATION.md) dodaje dokładną ograniczoną politykę startową `allowed_protocols`, wspólne egzekwowanie CTM/RCM w Core oraz efektywne limity/protokoły tylko do odczytu w zabezpieczonym API i dwujęzycznej stronie Połączenia. Domyślne wartości zachowują routing; zmiany wymagają restartu.

**Etap dostarczony w alpha-0.6.12:** [Monitoring transferów WebAdmin](WEBADMIN_TRANSFERS.md) dodaje obserwowane tempo CTM/RCM, odmów i kopii kolejek, ograniczony wykres oraz dostępną tabelę na stronie Połączenia. Lokalne obserwacje zerują się po błędzie, wykrytym restarcie i dłuższej przerwie; wspólne odpytywanie, pauza/ręczne odświeżanie, lokalne czyszczenie i EN/PL zachowują liczniki łączne oraz izolację poświadczeń.

**Etap dostarczony w alpha-0.6.11:** [Transfer Statistics](TRANSFER_STATISTICS.md) dodaje stałe zbiorcze liczniki wyników CTM/RCM, kolejek/błędów i raportów klientów, rozszerzenie zabezpieczonego API oraz dwujęzyczny monitoring Połączeń.

**Bieżący etap — alpha-0.6.5:** [Protocol Negotiation](PROTOCOL_NEGOTIATION.md) dodaje do Transfer Core własne wartości protokołu i jawne rozróżnienie zwykłego ADC/1.0 oraz wymagającego TLS ADCS/1.0. Czysty wybór preferencji/możliwości nie obniża wymaganego TLS. CTM/RCM zachowują wybraną nazwę i zgodność rozszerzeń, a odpowiedzi błędów klientów zachowują tokeny. Rzeczywisty ncdc sprawdza TLS klientów z weryfikacją certyfikatu przez oba transporty huba; zachowano regresję pełnego terminala.

**Etap dostarczony w alpha-0.6.4:** [Connection Routing](CONNECTION_ROUTING.md) łączy przyjmowanie i dostarczanie D/E CTM oraz RCM we wspólnym routerze SID, jednym typie niezmiennego pakietu i jednej ścieżce ograniczonych kolejek. Odbiorcami są ustalone okresy życia gotowych sesji: D tylko cel, E cel i niezależne echo źródła. Token nie wybiera odbiorców; zachowano role, walidację, błędy i prywatność. Testy równoległych par używają tego samego tokenu bez mieszania odbiorców.

**Etap dostarczony w alpha-0.6.3:** [ADC RCM](ADC_RCM.md) dodaje własną walidację D/E żądań odwrotnych i routing celu/echa przez Transfer Core, z pasywnym źródłem/aktywnym celem dla rodziny, kontrolą życia/adresu i wspólnymi kolejkami. CTM/RCM współdzielą walidację pól. Rzeczywisty ncdc sprawdza RCM→CTM i handshake obu ról; bez rejestru tokenów oczekujących i obsługi danych plików.

**Etap dostarczony w alpha-0.6.2:** [ADC CTM](ADC_CTM.md) dodaje własną walidację D/E CTM i rzeczywisty routing celu/echa przez Transfer Core, z kontrolą aktywności TCP źródła, życia/adresu, wspólnymi ograniczonymi kolejkami i handshake rzeczywistego ncdc. Protokół/port/token/rozszerzenia zachowują sprawdzony zapis i prywatność. RCM i dane plików pozostają kolejnymi etapami.

**Etap dostarczony w alpha-0.6.1:** [Transfer Core](TRANSFER_CORE.md) dodaje niezależny silnik C++20 koordynacji połączeń: ograniczone własne żądania, role aktywne/pasywne IPv4/IPv6 i niezmienne plany jednej próby związane z sesjami, anulowaniem i ponownymi kontrolami. Wspólna klasyfikacja adresów Users zachowuje Search. Routing CTM/RCM i dane plików pozostają kolejnymi etapami.

**Etap dostarczony w alpha-0.5.13:** [Monitoring wyszukiwań WebAdmin](WEBADMIN_SEARCH.md) dodaje lokalne tempo zapytań/wyników/odmów/kolejek, ograniczony wykres i dostępną tabelę przedziałów. Pierwszy odczyt, przerwy, wykryte zerowanie i błędy rozpoczynają nowy pomiar; pauza/ręczne odświeżanie i lokalne czyszczenie zachowują liczniki łączne. API/ustawienia i izolacja sekretu pozostają.

**Etap dostarczony w alpha-0.5.12:** [Konfiguracja i statystyki wyszukiwania](SEARCH_CONFIGURATION.md) udostępnia 19 liczników SCH/RES huba, wskaźnik przechowywanych okien tokenów z leniwym sprzątaniem i 16 efektywnych ustawień startowych przez uwierzytelnione API tylko do odczytu oraz dwujęzyczną stronę Search WebAdmin. Zakolejkowanie jest odrębne od dostarczenia; UDP między klientami jest wyłączone. Bez treści/historii i API zapisu konfiguracji.

**Bieżący etap — alpha-0.5.6:** [Search Routing](SEARCH_ROUTING.md) przekazuje sprawdzone SCH przez rzeczywiste ADC/ADCS: broadcast B/F i D/E związane z życiem celu współdzielą jeden niezmienny pakiet z oddzielnymi ograniczonymi kolejkami. Podane TO jest rejestrowane w Search Core; brak TO nadal jest poprawny. Obowiązują kontrole źródła/stanu/funkcji, jednokrotny dispatch i sprzątanie tokenów. RES/routing wyników pozostaje kolejnym etapem.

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

Zaimplementowano projekt React 19 / TypeScript / Vite w `webadmin/`, responsywny panel tylko do odczytu, katalogi EN/US i PL, pięć widoków opartych na hash (przegląd, połączenia, czat, bezpieczeństwo, baza), odświeżanie ręczne/co 5 sekund, ograniczoną historię obserwacji sesji oraz eksport JSON. Konfiguracja i logi są jawnie wyłączone jako przyszłe funkcje. Brak kont/logowania/ról, zmian administracyjnych, trwałych metryk i zmyślonych danych.

Domyślny panel pokazuje oczekiwanie/brak połączenia/błędy, a niedostępne liczniki kreskami. Dane pojawiają się tylko po poprawnej odpowiedzi API; błąd odświeżenia czyści wyświetlany stan i wykres. Znacznik ostatniego odczytu dotyczy ostatniej udanej próbki. Flaga bazy określa konfigurację przy starcie, nie bieżącą dostępność SQL. Liczniki sieci są niezależnymi odczytami; pamięć przeglądarki przechowuje do 30 ostatnich udanych obserwacji i zeruje historię po wykryciu spadku uptime. Logowanie gości ADC jest zaimplementowane; uwierzytelnianie kont i administracyjne sesje przeglądarkowe pozostają osobnymi przyszłymi etapami.

## Wymagania i budowanie

Node.js `^20.19.0 || >=22.12.0` i npm obsługujące package-lock v3. Zależności są przypięte w pliku lock; odtwarzalna instalacja to `npm ci`. Domyślne budowanie C++ nie wymaga Node/npm/przeglądarki. Pliki są UTF-8, tłumaczenia w `webadmin/src/languages/us` i `pl`. Domyślny język to EN/US; wyłącznie preferencja języka trafia do localStorage (z bezpiecznym fallbackiem po blokadzie pamięci).

```sh
cd webadmin
npm ci
npm run build
npm run dev
```

Vite nasłuchuje na `127.0.0.1:5173`, z wyłączonym CORS i ograniczonym serwowaniem plików. Bez skonfigurowanego adaptera WebAdmin oznacza wartości jako niedostępne. Polecenie `npm run preview` udostępnia statyczny podgląd builda pod `127.0.0.1:4173`. Oba polecenia służą do pracy lokalnej.

## Opcjonalny lokalny adapter deweloperski

Uruchom hub C++ z prywatnym API według [API.md](API.md), a następnie uruchom Vite z **tym samym efektywnym UID**. Użyj bezwzględnych ścieżek bez dowiązań symbolicznych. Gniazdo i jego katalog roboczy muszą być prywatne i należeć do tego UID. Katalogi nadrzędne muszą należeć do roota lub tego samego UID i chronić przed zapisem przez innych użytkowników. Prywatny katalog roboczy może znajdować się w katalogu roota z ustawionym bitem sticky, takim jak `/tmp`. Reguły ACL katalogów muszą zachować te ograniczenia. Użyj prywatnego pliku tokena z jednym dowiązaniem i 64 cyframi szesnastkowymi poza katalogiem WebAdmin.

```sh
cd webadmin
DC24H_API_SOCKET=/absolutny/prywatny/katalog/admin.sock \
DC24H_API_TOKEN_FILE=/absolutny/prywatny/katalog/admin.token \
  npm run dev
```

Adapter odczytuje token przy starcie i sprawdza jego właściciela, uprawnienia, liczbę dowiązań i format. Ścieżki podawaj w zmiennych serwerowych `DC24H_API_SOCKET` i `DC24H_API_TOKEN_FILE`. Trzymaj sekrety poza zmiennymi `VITE_*`, żądaniami i pamięcią przeglądarki. Adapter sprawdza gniazdo i jego prywatny katalog przed każdym połączeniem. Uruchom ponownie Vite po restarcie huba, wymianie katalogu roboczego lub rotacji tokena. Kontrola ścieżki zakłada zaufanie do UID i katalogu przez cały czas połączenia.

Lokalny monitoring przekazuje do C++ tylko GET `/admin-api/v1/status`, `/admin-api/v1/health` i `/admin-api/v1/users`. Sprawdza loopback, Host i pochodzenie żądania, dodaje własny nagłówek Bearer i stosuje limity ośmiu jednoczesnych żądań, dwóch sekund oraz 16 KiB na odpowiedź. Przeglądarka ogranicza odczyt stanu do czterech sekund i 16 KiB. Obie warstwy sprawdzają typ JSON i wybierają znane pola kontraktu v1. Wersja produktu może mieć obsługiwany format alpha, beta, RC z numerem builda lub stabilny format liczbowy. Liczniki muszą mieścić się w zakresie bezpiecznych nieujemnych liczb całkowitych JavaScript.

Używaj adaptera na zaufanym stanowisku jednego użytkownika. Procesy działające z innym lokalnym UID mogą połączyć się z portem TCP i odczytać dozwolone dane monitoringu. Zachowaj lokalny port i unikaj przekazywania go przez tunele lub proxy sieciowe. Dotychczasowe, uwierzytelniane funkcje administracyjne można włączyć na tym samym zaufanym stanowisku przez `DC24H_DEV_ADMIN=1`. Przy innych wdrożeniach korzystaj z uprawnień odrębnej bramy.

## Układ i zachowanie

Mobilna nawigacja utrzymuje fokus wewnątrz otwartego menu. Po zamknięciu wraca on do przycisku, a po wyborze widoku trafia na jego nagłówek. Wykres połączeń uwzględnia rzeczywisty upływ czasu i przerwy w odczytach. Pod wykresem widać ostatnią, minimalną i maksymalną wartość. Wybór języka zmienia etykiety, zapis czasu, jednostki i odmianę liczby odczytów.

Automatyczne odświeżanie działa co pięć sekund. Pauza zachowuje ostatni odczyt wraz z jego czasem. Po 15 sekundach panel oznacza dane jako nieaktualne, także po powrocie do uśpionej karty. JSON eksportu zawiera dozwolone pola i oryginalny `observed_at`. Eksport podczas pauzy lub po upływie terminu zawiera dodatkowo `"historical": true`. Błąd odczytu usuwa wyświetlane dane i blokuje eksport. Wersjonowane linki do dokumentacji odpowiadają wybranemu językowi.

## Apache2 i opcjonalna instalacja

`npm run build` tworzy statyczne pliki w `webadmin/dist`, ze względnymi ścieżkami zasobów i nawigacją hash. Do builda nie trafia serwer Node, token ani plugin deweloperski. Opcjonalna instalacja przez CMake:

```sh
npm --prefix webadmin ci
npm --prefix webadmin run build
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release -DDC24H_INSTALL_WEBADMIN=ON
cmake --build build-release --parallel 2
sudo cmake --install build-release --prefix /usr/local
```

Build zapisuje `webadmin/dist/.dc24h-build.json` z wersją WebAdmin, commitem Git i sumą SHA-256 każdego zasobu. CMake sprawdza manifest i pliki podczas konfiguracji oraz ponownie podczas instalacji. Zbuduj frontend z tego samego czystego checkoutu Git, z którego instalujesz. Ta opcja wymaga Pythona 3 i Gita. Użyj `--component WebAdmin`, aby zainstalować sam zweryfikowany frontend i przykład Apache. Instalator przygotowuje pełny katalog i przełącza go atomowo. Jeśli poprzedni katalog istnieje, zachowuje go w prywatnym katalogu obok i podaje jego ścieżkę.

[Przykład Apache2](../../config/apache2-webadmin.conf.example) serwuje `preview.html` pod `127.0.0.1:8080`. Wymusza lokalny dostęp, wyłącza indeksowanie katalogów, dodaje nagłówki ochronne i zwraca 403 dla `/admin-api/`. Użyj przykładu w katalogu głównym osobnego hosta wirtualnego. Włącz mod_headers oraz standardowe moduły katalogów i autoryzacji. Przy innym prefiksie ustaw `DocumentRoot` i `Directory` na zainstalowany katalog `share/dc24h/webadmin`. Przed włączeniem przykładu uruchom `apache2ctl configtest`.

## Weryfikacja

```sh
cd webadmin
npm run build
npm test
npx playwright install --with-deps chromium
npm run build:stage4:ui
npm run test:e2e
npm run test:static-preview
npm run test:integration -- ../build/dc24h
```

Testy przeglądarkowe korzystają z odrębnych portów loopback i danych testowych. Integracja czeka na gotowość API huba i Vite, generuje ruch ADC i sprawdza izolację tokena. Test podglądu instaluje zweryfikowany build produkcyjny w tymczasowym prefiksie i sprawdza w Chromium podglądy Apache HTTP, Apache HTTPS i Vite. Aby użyć zainstalowanego Chromium, ustaw `PLAYWRIGHT_CHROMIUM_EXECUTABLE=/usr/bin/chromium`.

Źródła: [Vite — uruchomienie](https://vite.dev/guide/), [ograniczenia serwera Vite](https://vite.dev/config/server-options), [React i TypeScript](https://react.dev/learn/typescript).

## Przykład HTTPS — alpha-0.1.11

Szablon HTTPS i przykład HTTP serwują `preview.html`. HTTPS wymaga dostępu przez loopback dla całego hosta wirtualnego i udostępnia wyłącznie podgląd z jego zasobami. Komponent instalacyjny `WebAdmin` zawiera oba przykłady. Zobacz opis certyfikatów, konfiguracji i testów w [Apache2 HTTPS](APACHE2_HTTPS.md).

## Bezpieczeństwo API — alpha-0.9.7

Udowodniony dostęp nadal trzyma grant, identyfikator sesji i sekret CSRF w pamięci strony. Każde wywołanie utrzymaniowe wysyła wszystkie trzy. Odczyt z samym grantem jest odrzucany przed gniazdem Unix. Nie dodano nowej strony. Zobacz [Bezpieczeństwo API](API_SECURITY.md).

## Bezpieczeństwo konta — alpha-0.9.6

WebAdmin pozostaje bez zmian. Zapis haseł i ochrona sekretu GPA/PAS zostają w hubie i w zaufanym API C++. Nie dodano strony, grantu ani pola statusu. Zobacz [Bezpieczeństwo konta](ACCOUNT_SECURITY.md).

## Bezpieczeństwo TLS — alpha-0.9.5

WebAdmin pozostaje bez zmian. Polityka certyfikatu i szyfrów działa w procesie huba. Nie dodano strony, grantu ani pola statusu. Zobacz [Bezpieczeństwo TLS](TLS_SECURITY.md).

## Limity ruchu — alpha-0.9.4

WebAdmin pozostaje bez zmian. Budżet obecności działa w procesie huba. Nie dodano strony, grantu ani pola statusu. Zobacz [Limity ruchu](TRAFFIC_LIMITS.md).

## Bezpieczeństwo sieci — alpha-0.9.3

WebAdmin pozostaje bez zmian. Kolejka TCP, limity buforów jądra i TCP user timeout działają w procesie huba. Nie dodano strony, grantu ani pola statusu. Zobacz [Bezpieczeństwo sieci](NETWORK_SECURITY.md).

## Bezpieczeństwo ADC — alpha-0.9.2

WebAdmin pozostaje bez zmian. Walidacja parsera i kontrola protokołu działają w procesie huba. Nie dodano strony, grantu ani pola statusu. Zobacz [Bezpieczeństwo ADC](ADC_SECURITY.md).

## Model zagrożeń — alpha-0.9.1

[Model zagrożeń](THREAT_MODEL.md) zapisuje, do czego zaufane są przeglądarka, adapter loopback i lokalne przykłady Apache. Pamięć strony nadal trzyma grant utrzymaniowy tylko po dowodzie. Nie dodano strony ani mechanizmu.

## Sesje bezpieczeństwa — alpha-0.8.15

Udowodniony dostęp trzyma grant, identyfikator sesji i sekret CSRF w pamięci strony. Każde wywołanie utrzymaniowe wysyła wszystkie trzy. Zapomnienie czyści wszystkie trzy. Żadna z tych wartości nie trafia do pamięci przeglądarki. Zobacz [Bezpieczeństwo API](API_SECURITY.md).

## Odwrotne proxy HTTPS — alpha-0.8.14

Drugi instalowany przykład przekazuje dozwoloną powierzchnię `/admin-api/v1` do adaptera loopback i usuwa token bearer klienta, ciasteczka oraz tożsamość z nagłówków proxy. Token usługi zostaje w adapterze. Gniazdo Unix C++ nie jest upstreamem Apache. Dostęp pozostaje lokalny. Zobacz [APACHE2_PROXY.md](APACHE2_PROXY.md).
