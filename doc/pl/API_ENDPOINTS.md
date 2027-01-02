# Endpointy lokalnego API

[Wróć do przewodnika](API.md)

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

`chat_configuration.guest_slow_mode` zawiera `mode` i liczbowy `interval_seconds`. `chat.slow_mode_observed` oraz `chat.slow_mode_limited` to dziesiętne ciągi z licznikami od uruchomienia. Pierwszy liczy symulowane odmowy, a drugi wiadomości odrzucone po włączeniu egzekwowania.

`server.adcs_keyprint` zawiera odcisk certyfikatu liścia używanego do nowych połączeń ADCS w postaci `SHA256/` i 52 znaków Base32. `server.pinned_adcs_url` jest dostępne, gdy operator podał adres ADCS w danych identyfikacyjnych hublisty i wynikowy adres mieści się w limicie tego formatu. Oba pola pochodzą z tego samego aktywnego kontekstu TLS. [Certyfikaty ADCS](ADCS_TLS.md)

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

Zmiana ustawień katalogu hubów na żywo zwraca 409, jeśli zapisany plik zmienił się po wczytaniu go przez hub. Po ręcznej edycji wczytaj plik poleceniem `!reload` przed zapisaniem kolejnych zmian w panelu.

Wyślij `{"operation":"session.idle.get"}` lub `{"operation":"session.idle.set","seconds":"1800"}` do `POST /stage4/v1/admin` z aktywną sesją i jej tokenem CSRF. Obie operacje wymagają uprawnienia `configuration.manage` i zwracają liczbę całkowitą w `data.seconds`. Prywatne API kont etapu IV przyjmuje te same operacje pod `POST /api/v1/stage4/admin` w polach formularza ze zweryfikowanym skrótem sesji. Zakres wynosi od 1 do 43 200 sekund (12 godzin), domyślnie 1800 sekund.

Operacje `hub.language.get` i `hub.language.set` pod tym samym publicznym adresem odczytują i ustawiają język komunikatów huba. Przy zapisie pole `code` zawiera dwuliterowy kod pakietu pisany małymi literami. Obie operacje wymagają uprawnienia `configuration.manage` i zwracają pola `code`, `available` i `editable` w `data`. Prywatna ścieżka działającego huba `POST /api/v1/stage4/hub/language` przyjmuje tę samą operację i skrót sesji. [Polecenia huba](HUB_COMMANDS.md#język-huba)

Wyślij `hub.welcome.get` lub `hub.welcome.set` z polem `role` na `POST /stage4/v1/admin`. Przy zapisie dodaj `message` i odczytaną wcześniej wartość w `expected`. Pusty ciąg w tych polach oznacza dziedziczenie ogólnego powitania. Zapis ze starszą wartością zwraca 409. Obie operacje wymagają uprawnienia `configuration.manage` i zwracają `data.role`, `data.message` (tekst lub `null`) i `data.editable`. Prywatny endpoint `POST /api/v1/stage4/hub/welcome` przyjmuje te same pola w formularzu ze skrótem sesji. [Powitania według rangi](HUB_COMMANDS.md#powitania-według-rangi)

Reguły wiadomości korzystają z `POST /stage4/v1/admin` z weryfikacją CSRF sesji i uprawnieniem `configuration.manage`. Prywatny endpoint `POST /api/v1/stage4/hub/messages` przyjmuje pola formularza i skrót sesji. `hub.messages.list` zwraca reguły, rewizję, dostępność edycji i komendy z niedostępnymi plikami serwera. W polu `expected` podaj ostatnio odczytaną rewizję. Konflikt zwraca 409.

| Operacja | Pola i wynik |
| --- | --- |
| `hub.messages.add`, `hub.messages.set` | `command`, `definition`, `description`, `sender`, `minimum`, `maximum`, `flags`, `interval_seconds`, `expected` i opcjonalne okno UTC `schedule_window`, np. `08:00-22:00` lub `08:00-22:00@MO,WE` |
| `hub.messages.delete`, `hub.messages.pause`, `hub.messages.resume`, `hub.messages.reload_source` | `command` i `expected` |
| `hub.messages.copy` | `source`, `command` i `expected` |
| `hub.messages.check` | `command` wskazuje zapisany szablon i wczytane pliki |
| `hub.messages.check_draft` | Pola definicji reguły do `interval_seconds` oraz opcjonalne `schedule_window`. Sprawdza szkic i pliki obecne na dysku |
| `hub.messages.preview_draft` | Pola jak w `hub.messages.check_draft`. Zwraca `command` i podgląd szkicu w `message` z aktualnymi danymi huba i domyślnym plikiem. Niedostępny podgląd ma wartość null |
| `hub.messages.status` | `command` i `expected`. Zwraca harmonogram i przerwę w sekundach, liczby odbiorców, ostatnie wykonanie z przyczynami pominięć i sumaryczne liczniki wysyłek jako napisy dziesiętne |
| `hub.messages.preview` | `command`, `expected`, `topic` i `country`. Puste `topic` używa bieżącego tematu, a puste `country` pliku domyślnego. Wynik zawiera `command` i `message`, które ma wartość null przy niedostępnym podglądzie |

Wynik sprawdzenia szablonu zawiera `command`, `warnings`, `truncated` i wykaz źródeł `source` z polami `kind`, `available` i `countries`. Każda uwaga zawiera `code`, `field` i `variable`. Dla wariantu krajowego lub zapasowego `XX` pojawia się też `country`. Odpowiedź zawiera do 24 uwag. Wartość true w `truncated` informuje o kolejnych uwagach. Podgląd z pliku krajowego zwraca też użyty wariant w `file_variant`. [Reguły wiadomości huba](HUB_COMMANDS.md#reguły-wiadomości-huba)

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
