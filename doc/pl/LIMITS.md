# Limits — alpha-0.3.12

Etap powstał bezpośrednio z main `4e54b2e0c18f39542cb550d07d4a527ca11a1e10` po scaleniu alpha-0.3.11 User Disconnect. Zachowano poprzednie etapy/historię; alpha-0.3.12 nie jest scalana automatycznie.

## Ustawienia i efektywna pojemność

Każde przyjęte połączenie ma jedną sesję i może zająć najwyżej jedno miejsce użytkownika. Limity obowiązują wspólnie na wszystkich nasłuchach ADC i ADCS.

| Ustawienie | Domyślnie | Zakres | Własność/rozliczanie |
| --- | --- | --- | --- |
| `[network] max_connections`, `--max-connections N` | 1024 | 1..65535 | Istniejące obiekty połączeń Network, także oczekujące TLS |
| `[users] max_sessions`, `--max-sessions N` | 65535 | 1..65535 | Wszystkie modele SessionManager aż do usunięcia |
| `[users] max_users`, `--max-users N` | 65535 | 1..65535 | Publiczne rejestracje od identyfikacji do usunięcia |
| `[users] max_users_0` do `max_users_6` | 0 | 0..65535 | Dodatkowy limit użytkowników danej rangi od identyfikacji do usunięcia |
| `[network] output_per_client_bytes` | 262144 | 128..16777216 | Budżet kolejki wyjściowej sesji w bajtach, w tym początkowej listy użytkowników |

Limit sesji to mniejsza z wartości `max_connections` i `max_sessions`. Limit użytkowników to mniejsza z wartości `max_users` i limitu sesji. Każdy z trzech limitów ogólnych wymaga dodatniej wartości. Domyślne efektywne limity sesji i użytkowników wynoszą 1024.

Od Build 34 klucze `max_users_0` do `max_users_6` odpowiadają kolejno rangom Guest, Registered, VIP, Moderator, Operator, Administrator i Owner. Wartość `0` lub pominięcie klucza wyłącza dodatkowy limit danej rangi. Każda ranga, w tym Owner, podlega limitowi ogólnemu i swojemu limitowi, jeśli jest ustawiony. Zmiany limitów użytkowników przez WebAdmin lub `!reload` obowiązują przy kolejnych przyjęciach. Zmiany limitów połączeń i sesji wymagają restartu huba.

Poniższa konfiguracja pozwala na maksymalnie 200 użytkowników łącznie, w tym do 150 gości i jednego Ownera, przy odpowiednich limitach połączeń i sesji.

```ini
[users]
max_users = 200
max_users_0 = 150
max_users_6 = 1
```

Przykład: max_connections=100, max_sessions=60 i max_users=40 pozwalają utrzymywać najwyżej 60 połączeń/modeli i 40 publicznych rejestracji. Pozostałe miejsca sesji pozwalają negocjować, ale poprawna tożsamość nie omija limitu użytkowników. max_connections=2 z nowymi limitami 65535 nadal oznacza najwyżej dwie sesje/osoby.

Konfiguracja stosuje kolejność wartości domyślne → INI → CLI. Zapisany profil może ustawić limit użytkowników ponad wartość z INI. Jawne `--max-users` zastępuje wartość z INI i stanowi górny pułap dla zapisanego profilu. Profil może obniżyć działający limit i zachowuje wartość zapisaną na potrzeby uruchomienia bez tej flagi. Każda wartość jest sprawdzana przed ograniczeniem pułapów. Log startowy podaje efektywne wartości.

## Odczyt pojemności i przywracanie konfiguracji

WebAdmin pokazuje zapisany limit i efektywną pojemność z ostatniego odczytu. Do zajętości wlicza rezerwacje od identyfikacji aż do usunięcia sesji, w tym oczekiwanie na powitanie i zamykanie. Dla każdej rangi liczba wolnych miejsc uwzględnia jej limit oraz wolne miejsca wspólne. Jeśli limit obniżono poniżej bieżącej zajętości, liczba wolnych miejsc wynosi zero, a zarezerwowane miejsca pozostają zajęte aż do ich zwykłego zwolnienia. Wolne miejsce użytkownika jest dostępne dla już negocjującej sesji, nawet gdy wszystkie miejsca sesji są zajęte. [Web API](API.md)

W profilu konfigurowalnym przez WebAdmin opcja **Przywróć limit z konfiguracji** usuwa zapisane nadpisanie wybranego zakresu. To samo robi `!webadmin set users.max_users_0 default` dla rangi Guest. Hub wraca do wartości z pliku INI lub opcji startowej. Zapisanie zera dla rangi utrzymuje jawne wyłączenie jej dodatkowego limitu, również po kolejnych przeładowaniach. [Polecenia huba](HUB_COMMANDS.md)

Podgląd w WebAdminie pokazuje efektywny pułap i wolne miejsca po zapisie przy ostatnio odczytanej zajętości. Panel sygnalizuje też oczekiwanie reaktora na wczytanie zapisanej wersji. Liczniki pokazują bramkę, która odrzuciła próbę, oraz czas z zajętością co najmniej 90% puli sesji i puli użytkowników. Czas jest mierzony zegarem monotonicznym. Rezerwacje są uwzględniane do zakończenia sprzątania sesji.

Gdy lista powitalna nie mieści się w kolejce wyjściowej, hub zamyka połączenie przed przyznaniem miejsca użytkownika. Przy dużych listach można ustawić większy `output_per_client_bytes` w sekcji `[network]` i uruchomić hub ponownie. Windows przyjmuje też to samo pole jako liczbę w samodzielnym profilu JSON. Wspólny budżet wyjściowy wszystkich sesji wynosi 16 MiB.

## Przyjęcie i zwolnienie

Po accept Network sprawdza limit połączeń i efektywny limit sesji SessionManager przed przyjęciem per-IP oraz alokacją tokena transportu, TLS, obserwacji, Peer protokołu i modelu Session. Nadmiarowe gniazdo jest od razu zamykane bez danych aplikacji i zdarzenia cyklu życia. Dotyczy to TCP i niedokończonego TLS. Połączenie TCP w jądrze mogło już się udać. Odrzucenia zwiększają istniejący ogólny licznik rejected i używają ograniczanych ostrzeżeń; nie są odrzuceniami limitów security ani udanymi przyjęciami per-IP.

`users::Limits::bounded_by` oblicza efektywne limity sesji i użytkowników. `SessionManager` rozlicza wspólną pojemność i miejsca przypisane poszczególnym rangom. `SessionManager::add` zwraca `capacity_reached` przed alokacją modelu i przesunięciem granicy ID. Konstruktor `SessionManager(capacity)` ustawia równe limity sesji i użytkowników.

`SessionManager::identify` sprawdza stan, czas, tożsamość i kolizje SID/CID/nicka. Przy wyczerpaniu wspólnego limitu lub limitu rangi zwraca odpowiednio `user_capacity_reached` lub `role_capacity_reached` przed alokacją indeksów i zmianą modelu. Maksymalny rozmiar `UserRegistry` i `NickManager` odpowiada pojemności sesji, więc można zwiększyć limit użytkowników w trakcie pracy huba. Błąd przy wstawianiu indeksów wycofuje rezerwacje i umożliwia ponowienie na dostępnym miejscu. Zarejestrowany użytkownik może aktualizować dane lub nick przy pełnym rejestrze bez zajmowania drugiego miejsca.

`LoginHub` sprawdza limit ogólny po weryfikacji początkowego INF. Przed przygotowaniem powitania oraz listy użytkowników sprawdza ponownie limit ogólny i limit ustalonej rangi. Dla konta ranga pochodzi z poprawnie uwierzytelnionej sesji. `SessionManager` rezerwuje miejsce tej rangi podczas rejestracji i zwalnia je podczas usuwania modelu. Po osiągnięciu limitu hub wysyła status `ISTA 211`, własne `IQUI` i zamyka połączenie. [ADC STA](https://adc.sourceforge.io/ADC.html#_sta)

Miejsca sesji obejmują accepted, negotiating, identified, ready, closing i zakończone modele aż do remove. Miejsca użytkowników obejmują identified oczekujących na powitanie, ready i rejestracje closing/closed aż do remove. Utrata gotowości, rozpoczęcie końcowego opróżnienia i samo zakończenie cyklu życia nie zwalniają pojemności. Historyczna gotowość i pending per-IP pozostają niezależne. UserDisconnect zwalnia protokół/SID, kolejkę i publiczne indeksy w dotychczasowej kolejności; usunięcie modelu oddaje odpowiadające miejsce. Błąd anonimowego połączenia zwalnia tylko miejsce sesji. Odrzucone przyjęcie nie zajmuje miejsca użytkownika.

## Dotychczasowe zabezpieczenia i ograniczenia

Nadal działają limity aktywnych/pending per-IP, globalny pending, tempo przyjęć/tożsamości/ramek, łączne budżety negocjacji, bajty wyjścia i terminy cyklu życia. Mogą one odrzucić połączenie przed nową bramką użytkowników; podniesienie jednego pułapu nie wyłącza pozostałych. CID pozostaje unikalny, a lokalne SessionId nie są używane ponownie. Etap nie wprowadza reguł wielu sesji konta, trwałych kwot, automatycznego skalowania ani miejsc zarezerwowanych dla operatora.

Domyślny język huba to EN/US. `languages/us` i `languages/pl` zawierają ostrzeżenia, diagnostykę walidacji, pomoc i opisy odmowy ADC. Uwierzytelniony Pinger korzysta z miejsca sesji na czas odczytu statystyk i omija bramkę publicznej rejestracji użytkownika.

## Weryfikacja

`users.limits` sprawdza zakresy/wartości domyślne/efektywne pułapy, programowe odrzucenie przed ograniczeniem, stary konstruktor, odmowę sesji bez zużycia ID i limity użytkowników w identified/ready/closing/closed. Dowodzi odmowy bez alokacji i częściowych indeksów, rezerwacji do remove, rename/kolizji przy pełnym rejestrze, rollback/retry alokacji z zachowaniem innego użytkownika i odmowy LoginHub przed powitaniem/listą ze stabilnym przypiętym buforem innego odbiorcy. Późniejsze przyjęcie odzyskuje miejsce bez odrzuconych/starych użytkowników na liście.

`users.limits.process` używa prawdziwych mieszanych gniazd ADC/ADCS. Osobno ustawia jako niższy limit połączeń i sesji, utrzymuje anonimowe TLS, odrzuca gniazda obu nasłuchów bez przyjęcia TLS, sprawdza API active/accepted/security i ograniczane ostrzeżenia, potem potwierdza sprzątanie/ponowne użycie. Limit użytkowników wielokrotnie daje ISTA 211 → własne IQUI bez publicznego join/quit, zachowuje działanie istniejących klientów przy pełnym rejestrze, zamyka właściciela i ponownie przyjmuje ten sam CID/nick z nowym SID. Każde przyjęte życie ma jedno zdarzenie końcowe; prywatne odrzucone nicki nie trafiają do logu.

Testy konfiguracji obejmują zakresy INI/CLI, duplikaty/brak/błędne wartości, pierwszeństwo, programowe Settings i pomoc/ostrzeżenie US/PL. Testy Network odrzucają błędne surowe limity. Rzeczywisty ncdc ADC/ADCS pracuje z max_sessions=3/max_users=2, z obserwatorem zapełnia limit użytkowników, aktualizuje dane i łączy się ponownie po sprzątaniu. Zachowano regresje security/pending, timeoutów, list/aktualizacji, rozłączeń, MariaDB, API i Apache. Błędy C++ wstrzykiwane są w badane alokacje rejestru, bez dowolnych awarii systemu/pozostałych alokatorów. [TESTING.md](TESTING.md) podaje lokalne polecenia/wyniki.
