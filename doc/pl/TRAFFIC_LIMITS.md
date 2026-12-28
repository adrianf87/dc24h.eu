# Limity ruchu — alpha-0.9.4

Spam i nadmierny ruch obecności. Ten etap ogranicza aktualizacje INF gotowej sesji, zanim zostaną zapisane i rozesłane. Gałąź powstaje z main `2daeb20`. Nazwa gałęzi to `alpha-0.9.4`.

Wiadomości czatu mają już kubełek żetonów. Zapytania i wyniki wyszukiwania mają własny. Żądania połączenia wychodzące i przychodzące mają własny. Nadal działa ogólny limit ramek. Ten etap nie zastępuje tych budżetów i nie miesza aktualizacji obecności z kubełkiem czatu.

## INF gotowej sesji

Każde połączenie ma jeden stały `PresenceGuard`. To nie jest klucz INI. Kubełek startuje pełny: 8 aktualizacji, potem 4 aktualizacje na sekundę. Hub sprawdza stan połączenia, typ wiadomości i źródłowy SID przed naliczeniem. INF logowania używa stanu identify i podlega odrębnym zasadom przyjęcia.

Każdy INF gotowej sesji, który przejdzie te kontrole, jest naliczany, także aktualizacja zawierająca wyłącznie nieznane pola. Hub waliduje pola przed sprawdzeniem zasad dotyczących nicku i zapisuje aktualizację tylko wtedy, gdy pełny publiczny INF mieści się w limicie kolejki klienta. Przekroczenie limitu częstotliwości pozostawia połączenie otwarte i zachowuje dotychczasowe dane publiczne. Nadawca dostaje co najwyżej jedno powiadomienie `ISTA 100` na sekundę, `Presence update rate limit exceeded`, wraz z fourcc polecenia. Kolejna odmowa w tej samej sekundzie jest cicha. Strażnik nie zachowuje tekstu pól.

STA zostaje poza tym kubełkiem, więc peer nadal może zgłosić wynik połączenia w istniejącym limicie ramek. Keepalive zostają na tym limicie ramek. Test porządkujący, który potrzebuje wielu znaczników, używa STA, a nie INF.

Od RC.2 Build 88 hub pomija powiadomienie o limicie INF, gdy brakuje miejsca
w kolejce klienta lub kolejce łącznej. Połączenie i oczekujące dane pozostają
dostępne. Test `adc.presence` sprawdza przypadek pełnej kolejki klienta.

## Bez zmian

Schemat v9 pozostaje bez zmian. Nie dodano licznika statusu, strony WebAdmin, ciągu językowego, klucza INI ani ustawienia Apache. Check status zostaje na GitHub-hosted Ubuntu 24.04. To nie jest limit pasma, nie jest ochroną przed DDoS i nie zamyka zagrożenia szczątkowego T13. Klient, który przejdzie przyjęcie, nadal może zużywać CPU na TLS i hashowanie hasła. HTTP/2, OCSP, automatyczne odnawianie i publiczna uwierzytelniona brama pozostają niezaimplementowane.

`adc.presence` sprawdza zapas, ułamkowe uzupełnienie, jedno powiadomienie na sekundę, zegar cofnięty oraz to, że jedna wiadomość czatu nadal przechodzi po odmowie obecności. `adc.presence.process` sprawdza ten sam limit na ADC i ADCS, w tym cichą drugą odmowę i niezależną wiadomość czatu.
