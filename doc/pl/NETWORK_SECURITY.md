# Bezpieczeństwo sieci — alpha-0.9.3

Ochrona połączeń TCP, timeouty i limity buforów. Ten etap ogranicza kolejkę nasłuchu jądra oraz, na każdym przyjętym gnieździe, które hub zatrzymuje, bufory jądra wysyłania i odbioru oraz TCP user timeout. Gałąź powstaje z main `95abd7e`. Nazwa gałęzi to `alpha-0.9.3`.

Timeouty aplikacji — bezczynność, uzgadnianie, niepełna ramka, logowanie, wyjście i zamknięcie — już istnieją. Istnieją też przyjęcie według adresu, budżety ramek i logowania, limit ramki parsera 16384 bajtów, odczyt aplikacji 8192 bajtów i kolejki wyjścia. Ten etap ich nie zastępuje. To nie jest limit pasma, ochrona przed DDoS ani zamknięcie zagrożenia szczątkowego T13.

## Kolejka nasłuchu

`listen` używa `listen_backlog` (128) zamiast `SOMAXCONN`. Jądro może nadal zastosować mniejszy `somaxconn`. Istniejący test procesu otwiera naraz 48 klientów i ta seria mieści się w tej kolejce. Samo gniazdo nasłuchu nie dostaje limitu bufora połączenia. Mały bufor nasłuchu nie ograniczałby pewnie przyjętych gniazd i mógłby zmniejszyć kolejkę accept.

## Przyjęte gniazda

`protect_tcp_socket` działa dopiero po przydziale identyfikatora sesji i przed TLS, i tylko dla gniazda, które hub zatrzyma. Nadmiar połączeń, bany i odmowa przyjęcia nadal zamykają gniazdo przed tym wywołaniem.

Wywołanie ustawia:

- `SO_RCVBUF` i `SO_SNDBUF` na `socket_buffer_bytes` (65536). Linux zgłasza wartość od żądania do dwukrotności żądania, bo dolicza narzut księgowania. Test jednostkowy przyjmuje ten domknięty zakres.
- `TCP_USER_TIMEOUT` na stałe `120000` milisekund. Termin jądra działa niezależnie od skonfigurowanego limitu bezczynności.

`TCP_USER_TIMEOUT` ogranicza czas oczekiwania przy zatrzymanej transmisji TCP. Po włączeniu limitu bezczynności hub rozłącza klientów, od których przez zadany czas nie otrzymał danych. Po wyłączeniu limitu zalogowany klient może bezterminowo zajmować miejsce połączenia i sesji przy braku danych oczekujących na wysłanie lub potwierdzenie. [Ustawienia limitu bezczynności](CONFIGURATION.md)

Zły deskryptor, timeout poza 1–86400000 ms albo nieudane `setsockopt` zwraca fałsz. Wcześniejsza opcja w tym samym wywołaniu może już być ustawiona. Wywołujący wtedy zwalnia przyjęcie klienta, liczy jedno zwykłe odrzucenie, zapisuje ograniczone ostrzeżenie `TCP socket protection failed; peer rejected` i zamyka gniazdo. Ostrzeżenie korzysta z istniejącego budżetu pięciu sekund. Reaktor pracuje dalej. Identyfikator sesji zwalnia uchwyt pętli accept. Nie dodano nowej przyczyny zamknięcia.

Bufor odczytu aplikacji to dotychczasowe 8192 bajty, teraz nazwane `read_buffer_bytes`. Każda partia accept nadal obsługuje co najwyżej 64 klientów. Każda tura odczytu klienta to nadal co najwyżej 8 × 8192 bajty. `TCP_NODELAY` nie jest ustawiane. Prywatne gniazdo Unix API nie jest gniazdem TCP i pozostaje bez zmian.

## Bez zmian

Schemat v9 pozostaje bez zmian. Nie dodano licznika statusu, strony WebAdmin, ciągu językowego, klucza INI ani ustawienia Apache. Check status zostaje na GitHub-hosted Ubuntu 24.04. HTTP/2, OCSP, automatyczne odnawianie i publiczna uwierzytelniona brama pozostają niezaimplementowane. Klient, który przejdzie przyjęcie, nadal może zużywać CPU na TLS i hashowanie hasła. Limity buforów jądra nie są limitem pasma w bajtach.

`network.unit` sprawdza stałe, odrzuca zły deskryptor i zerowy termin jądra oraz sprawdza obie opcje bufora i `TCP_USER_TIMEOUT` na lokalnym gnieździe TCP.

Test procesu ogranicza bufor wysyłania serwera do 1024 bajtów, sprawdza produkcyjną wartość `TCP_USER_TIMEOUT` na przyjętych gniazdach oraz weryfikuje terminy wysyłania i zamykania przy wyłączonym limicie bezczynności.
