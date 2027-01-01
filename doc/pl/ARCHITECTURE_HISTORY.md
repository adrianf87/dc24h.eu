# Historia architektury

[Wróć do przewodnika](ARCHITECTURE.md)

## Zależności — alpha-0.9.17

`dependencies.audit` czyta sekcję dynamiczną trzech plików huba i porównuje ją z dozwolonymi nazwami soname. Sprawdza też lockfile WebAdmin i testy bezpieczeństwa, które CMake rejestruje zawsze. Plik wykonywalny huba nie dostaje biblioteki dla tego sprawdzenia. Zobacz [Zależności](DEPENDENCIES.md).

## Testy przeciążenia — alpha-0.9.16

`dc24h_stress` powtarza istniejące limity ramek, klientów, logowania, czatu i sesji przez stałą liczbę rund i sprawdza, że zajętość wraca do zera. Plik wykonywalny huba nie łączy tej biblioteki i nie uruchamia jej przy starcie. Zobacz [Testy przeciążenia](STRESS.md).

## Bezpieczeństwo pamięci — alpha-0.9.15

`DC24H_SANITIZER` wybiera AddressSanitizer, UndefinedBehaviorSanitizer albo ThreadSanitizer dla całego buildu. Zwykły build zostawia przełącznik pusty. Zobacz [Bezpieczeństwo pamięci](MEMORY_SAFETY.md).

## Optymalizacja — alpha-0.9.14

Ramki routingu używają jednej alokacji `std::make_shared` na ramkę i jej blok kontrolny. Początkowa lista użytkowników zachowuje kodowanie zmierzone dla budżetu wyjścia, a logowanie kolejkuje te bajty. Zobacz [Optymalizacja](OPTIMIZATION.md).

## Profilowanie — alpha-0.9.13

`dc24h_profile` mierzy `allows`, `moderate` i istniejące predykaty ról dla stałej sekwencji wejść, a potem nazywa najwolniejszy etap. Plik wykonywalny huba nie łączy tej biblioteki i nie uruchamia jej przy starcie. Zobacz [Profilowanie](PROFILING.md).

## Pomiary — alpha-0.9.12

`dc24h_benchmark` mierzy `allows` i `moderate` dla stałej sekwencji wejść. Plik wykonywalny huba nie łączy tej biblioteki i nie uruchamia jej przy starcie. Zobacz [Pomiary](BENCHMARK.md).

## Próbka procesu — alpha-0.9.11

Trasa statusu czyta `/proc/self/stat` w wątku API i kopiuje liczniki sesji oraz próbki opóźnień z reaktora. Istniejący obiekt `dashboard` pozostaje bez zmian. Zobacz [Monitorowanie](MONITORING.md).

## Bezpieczeństwo logów — alpha-0.9.10

Logger tworzy plik w trybie `0600` albo dopisuje do istniejącego pliku o tym trybie, jednym dowiązaniu i tym samym właścicielu. Skutki bezpieczeństwa mają osobne okno 32 zapisów i nie zawierają danych klienta. Zobacz [Bezpieczeństwo logów](LOGGING_SECURITY.md).

## Bezpieczeństwo systemu — alpha-0.9.9

Wysłana jednostka ma `Type=simple` i uruchamia ten sam proces na pierwszym planie. Sandbox nakłada systemd; proces nadal kończy po SIGTERM i nadal sam się nie instaluje. Zobacz [Bezpieczeństwo systemu](SYSTEM_SECURITY.md).

## Bezpieczeństwo bazy danych — alpha-0.9.8

`backup` uruchamia `START TRANSACTION WITH CONSISTENT SNAPSHOT`, zapisuje prywatny plik z sumą kontrolną i wycofuje migawkę. `restore` sprawdza końcówkę przed jakimkolwiek SQL i wstawia wiersze do pustych tabel aplikacji. Utracone potwierdzenie zatwierdzenia pozostaje `outcome_unknown`. Zobacz [Bezpieczeństwo bazy danych](DATABASE_SECURITY.md).

## Bezpieczeństwo API — alpha-0.9.7

`AccessGate::authorize` porównuje identyfikator sesji i sekret CSRF przy każdym wywołaniu utrzymaniowym, także przy odczycie. Dowód hasła nie wywołuje `authorize`. Adapter loopback odrzuca podany grant bez obu wartości, zanim otworzy gniazdo Unix. Status i health nadal wymagają tylko bearer. Zobacz [Bezpieczeństwo API](API_SECURITY.md).

## Bezpieczeństwo konta — alpha-0.9.6

`AdcAuthenticationDirectory::prepare` rozpoznaje konto i zostawia sekret ADC zapieczętowany. `LoginHub` woła `open_challenge` dopiero po sprawdzeniu bana konta i `admit_account`. Zapis odmawia identycznego hasła konta i hasła ADC po dowodzie scrypt. Gniazdo Unix API pozostaje bez zmian. Zobacz [Bezpieczeństwo konta](ACCOUNT_SECURITY.md).

## Bezpieczeństwo TLS — alpha-0.9.5

`adcs::Context` w `dc24h_adcs` stosuje politykę liścia i listę szyfrów AEAD przy tworzeniu kontekstu TLS, zanim otworzą się nasłuchy. `--check-config` używa tego samego konstruktora. Gniazdo Unix API pozostaje bez zmian. Zobacz [Bezpieczeństwo TLS](TLS_SECURITY.md).

## Limity ruchu — alpha-0.9.4

`PresenceGuard` w `dc24h_adc` jest przy każdym połączeniu. `LoginHub` nalicza INF w stanie NORMAL przed `InfUpdates::apply`. Odmowa pomija zapis i rozesłanie. Gniazdo Unix API pozostaje bez zmian. Zobacz [Limity ruchu](TRAFFIC_LIMITS.md).

## Bezpieczeństwo sieci — alpha-0.9.3

`protect_tcp_socket` w `dc24h_network` ustawia `SO_RCVBUF`, `SO_SNDBUF` i `TCP_USER_TIMEOUT` na zatrzymanym przyjętym gnieździe przed TLS. Kolejka nasłuchu ma 128. User timeout jest istniejącym timeoutem bezczynności. Niepowodzenie zwalnia przyjęcie klienta i zamyka gniazdo. Gniazdo Unix API pozostaje bez zmian. Zobacz [Bezpieczeństwo sieci](NETWORK_SECURITY.md).

## Bezpieczeństwo ADC — alpha-0.9.2

`dc24h_adc` udostępnia `control_message`. `ConnectionStateMachine::observe` wywołuje je, gdy nazwa komendy zgadza się z rodzajem, a przed sprawdzeniem stanu, źródła i sekwencji. Funkcja jest tą samą bramą kierunku, typu i komendy. Składnia argumentów zostaje w parserze. Status kierowany poza NORMAL pozostaje sprawdzeniem automatu. Zobacz [Bezpieczeństwo ADC](ADC_SECURITY.md).

## Model zagrożeń — alpha-0.9.1

Granice zaufania nasłuchu huba, sesji ADC, prywatnych gniazd Unix, adaptera loopback i lokalnych przykładów Apache zapisuje [Model zagrożeń](THREAT_MODEL.md). Ten etap tych granic nie przesuwa.

## Sesje bezpieczeństwa — alpha-0.8.15

Brama dostępu utrzymaniowego nadal trzyma cztery sloty w pamięci. Dowód zwraca teraz publiczny identyfikator sesji i sekret CSRF razem z grantem. Zapisy sprawdzają oba sekrety na tym slocie. Licznik sesji ogranicza ten grant do 24 żądań w ciągu 10 sekund. Trasy status i health procesu huba pozostają bez zmian. Zobacz [Sesje bezpieczeństwa](SECURITY_SESSIONS.md).

## Odwrotne proxy Apache2 — alpha-0.8.14

Kolejny instalowany przykład zachowuje tę politykę TLS i przekazuje dozwoloną listę API WebAdmin do adaptera HTTP na loopbacku. Poświadczenia klienta i tożsamość z nagłówków proxy są najpierw usuwane. Gniazdo Unix API i token usługi pozostają poza Apache. Tożsamość przyjęcia w hubie nie zmienia się. Zobacz [APACHE2_PROXY.md](APACHE2_PROXY.md).
