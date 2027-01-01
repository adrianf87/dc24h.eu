# Logowanie — alpha-0.1.6

**Etap dostarczony w alpha-0.3.12:** [Limits](LIMITS.md) dodaje konfigurowalne limity sesji/użytkowników wspólne dla ADC/ADCS, ograniczone limitem połączeń. SessionManager transakcyjnie sprawdza pojemność; LoginHub odrzuca pełny rejestr przed przygotowaniem powitania/listy przez ISTA 211 i własne IQUI. Rezerwacje closing liczą się aż do sprzątania. Starsze opisy zachowują zakres historyczny.

**Etap dostarczony w alpha-0.2.10:** [Bezpieczeństwo negocjacji](NEGOTIATION_SECURITY.md) dodaje limity oczekujących sesji, łączne budżety wejścia do gotowości i wspólne limity prób przed INF/Tiger. Opisy historyczne poniżej zachowują pierwotny zakres.

**Etap dostarczony w alpha-0.2.9:** [STA/QUI](ADC_STATUS.md) dodaje walidację semantyki statusów/rozłączeń, kontrolowany routing B/D/E/F, dokładniejsze błędy i ograniczone końcowe ISTA/własne IQUI. Opisy historyczne poniżej zachowują zachowanie pierwotnych wersji.

Aktualny logger zapisuje ograniczone rekordy UTC na stderr lub do rotowanego zwykłego pliku. Log tekstowy i opcjonalny JSONL korzystają z niezależnych kolejek i procesów zapisujących. Przed zniszczeniem loggera zatrzymaj i dołącz wątki, które go wywołują. Komunikaty domyślnie korzystają z katalogu US. Polski wybiera ustawienie PL. Dane protokołu i klucze zdarzeń zachowują oryginalną pisownię.

## Poziomy i ustawienia

| Ustawienie | Emitowane poziomy |
| --- | --- |
| `info` (domyślne) | INFO, WARN, ERROR |
| `warning` | WARN, ERROR |
| `error` | ERROR |
| `off` | Brak |

INFO obejmuje wersję/start, niesekretne limity/liczby nasłuchów, gotowość portów, Core, sygnały i liczniki końcowe. WARN obejmuje błędne/ucięte ramki ADC, limit połączeń, bezczynność, negocjację TLS i błędy I/O klienta. ERROR opisuje błędy startu/infrastruktury oraz brak zasobów. Błędy argumentów i wynik sprawdzenia konfiguracji trafiają bezpośrednio na stdout/stderr przed utworzeniem loggera; `off` ich nie ukrywa.

```ini
[logging]
level = info
file = stderr
connections = off
```

```sh
./build/dc24h --config config/dc24h.ini.example \
  --log-level info --log-file /var/log/dc24h/hub.log --log-connections on --language pl
```

`--log-file -` wybiera stderr. Prawa, aliasy, ścieżki względne i pierwszeństwo INI/CLI opisuje [CONFIGURATION.md](CONFIGURATION.md). Nowy plik ma tryb `0600`. Istniejący plik jest dopisywany tylko wtedy, gdy ma już tryb `0600`, należy do tego użytkownika i ma jedno dowiązanie. Zobacz [historię zabezpieczeń logów](LOGGING_SECURITY.md). Plik jest otwierany/sprawdzany także przy `off`. Katalogi nie powstają automatycznie.

## Zdarzenia połączeń i prywatność

Wpisy INFO dla klientów wymagają `connections=on` lub `--log-connections on` oraz poziomu `info`; domyślnie są wyłączone. Rekord zawiera tylko wewnętrzny token, transport i stałą nazwę zdarzenia:

```text
2026-11-09T00:00:00Z [INFO] Połączenie id=2 transport=ADCS event=tls_ready
```

Enum `ConnectionEvent` dopuszcza accepted, peer_closed, tls_ready, tls_handshake_failed, tls_closed, tls_read_error, tcp_read_error, socket_error, idle_timeout, handshake_timeout, shutdown, security_quota i partial_frame_timeout. API przyjmuje enum, liczbowe ID i flagę TLS, bez dowolnego tekstu zdarzenia. ID jest tymczasowe i lokalne dla procesu, nie oznacza uwierzytelnionego konta. Negocjacja TLS nie oznacza logowania ADC. Zdarzenie `tls_closed` oznacza odebranie powiadomienia o zamknięciu TLS od klienta.

Rekordy nie otrzymują adresów/portów klientów, nicków, CID/PID, hashy PAS ani treści ramek. Gotowość nasłuchu nadal podaje jawny lokalny adres bind. Podsumowanie startu zawiera liczby nasłuchów, limity, timeout i stan logowania połączeń, bez ścieżek INI/logu/klucza. Wywołujący ogólne info/warning/error także musi pomijać sekrety: oczyszczanie nie usuwa dowolnych poufnych tekstów.

Zapisy bezpieczeństwa mają poziom WARN i działają również przy wyłączonych zdarzeniach połączeń. Zawierają stałą nazwę wyniku w polu `Security record=`, bez ID klienta ani transportu. Zapisują m.in. odmowę logowania, przekroczenie limitów, błędy negocjacji TLS, kick i ban.

## Limity i duży ruch

Wszystkie trzy budżety korzystają z zegara monotonicznego. Pierwsze zdarzenie otwiera własne jednosekundowe okno każdego budżetu, a następne zdarzenia odnawiają okno po jego upływie. Na granicy sąsiednich okien możliwy jest chwilowy skok ruchu. Jedno okno pozwala zapisać do 64 rekordów połączeń, 32 rekordów bezpieczeństwa i 32 rekordów [czatu](CHAT_LOGGING.md). Po upływie okna logger ma gotowe podsumowanie WARN, nawet gdy ruch ustał. Jeśli wyjście działa, logger kolejkuje raport, gdy zwolni się miejsce dla WARN. Przy pełnej kolejce liczby sumują się do czasu zwolnienia miejsca. Podczas pracy każda kategoria może zakolejkować jedno podsumowanie na sekundę. Przy zamykaniu logger próbuje zapisać końcowe podsumowania w czasie przeznaczonym na opróżnienie kolejek.

Kolejka tekstowa mieści 256 rekordów. Z tej pojemności 16 miejsc jest zarezerwowanych dla WARN i ERROR, a kolejne 16 dla ERROR. INFO jest przyjmowane poniżej 224 zajętych miejsc, WARN poniżej 240, a ERROR poniżej 256. Przyjęte wpisy zachowują kolejność. Ostrzeżenie o przepełnieniu podaje sumę oraz liczbę odrzuconych wpisów INFO, WARN i ERROR. JSONL ma niezależną kolejkę. Każde wyjście może dodatkowo mieć jeden rekord oczekujący na potwierdzenie. Zapis i retencja mają charakter diagnostyczny.

Reaktor sieci osobno emituje najwyżej jedno ostrzeżenie na pięć sekund dla każdej kategorii: błędne ramki (także ucięty EOF), limit połączeń, zwykła bezczynność, błąd tworzenia/negocjacji TLS, termin negocjacji oraz I/O klienta. Kategorie są niezależne: limit nie tłumi ostrzeżenia o bezczynności. Pominięte ostrzeżenia nie mają kolejki ani osobnych raportów; zbiorcze liczniki parsera/sieci pozostają dostępne przy stopie INFO. Błędy accept/watch zachowują sekundową przerwę nasłuchu. Bezpośrednie wywołania warning/error loggera nie mają globalnego limitu.

Treść rekordu ma do 1024 bajtów razem ze znacznikiem `...[truncated]`, poza prefiksem czasu/poziomu i końcowym LF. Wejście jest ograniczane przed tłumaczeniem, bez kopiowania dowolnie dużego widoku. utf8proc zamienia błędne bajty, znaki Cc/Cf (m.in. ESC, CR/LF/NUL i sterowanie bidi), separatory wiersza/akapitu na `?`. Pozostały tekst, w tym polski i emoji, zachowuje UTF-8. Ucięcie zachowuje granice kodów znaków, ale niekoniecznie całych grafemów. Źródło: [utf8proc](https://juliastrings.github.io/utf8proc/doc/utf8proc_8h.html).

## Ograniczenia operacyjne

Reaktor formatuje i kolejkuje ograniczone wpisy. Każdy proces zapisujący obsługuje własne wyjście. Ponawia przerwane operacje i wznawia krótkie zapisy od pozostałych bajtów. Po niepełnym rekordzie tekstowym kolejny poprawny wpis zaczyna się w nowym wierszu. Błąd otwarcia skonfigurowanego pliku tekstowego przerywa start huba.

Podczas zamykania oba wyjścia mają wspólną sekundę na opróżnienie kolejek. Po terminie hub odrzuca wpisy oczekujące lub niepotwierdzone, zamyka kanały komunikacji i wysyła SIGKILL do procesów, które jeszcze działają. Zamykanie huba nie czeka na zablokowaną operację plikową loggera. Nadzorca daje procesom potomnym 15 sekund. Dostarczone jednostki systemd mają limit 20 sekund i używają `KillMode=mixed`, aby zakończyć pozostałe procesy jednostki. Proces w nieprzerywalnym stanie jądra może przeżyć SIGKILL do zakończenia operacji w jądrze. Nagłe zakończenie huba może utracić kolejkę. Blokujące `Logger::flush()` wywołuj poza reaktorem. [Polityka zakończenia systemd](https://www.freedesktop.org/software/systemd/man/latest/systemd.kill.html), [stany oczekiwania jądra Linux](https://docs.kernel.org/6.11/driver-api/basics.html), [Testowanie](TESTING.md)

### Retencja plików

Każdy zarządzany dziennik zachowuje jeden plik aktywny i jedną kopię `.1`. Zapisujący rotuje przed dopisaniem rekordu, który przekroczyłby 16 MiB. Dotychczasowy plik aktywny staje się kopią. Zastany większy plik może przekraczać limit, dopóki pozostaje pierwszą kopią. Pliki aktywne mają wyłączną blokadę. Przed rotacją zapisujący sprawdza tożsamość katalogu, właściciela, tryb `0600`, liczbę dowiązań, aktywną nazwę i tożsamość plików chronionych. Jeśli po przeniesieniu pliku nie da się utworzyć nowego, zapisujący log tekstowy zachowuje kopię i ponawia wyłączne otwarcie pod pierwotną nazwą. Zajęta ścieżka powoduje odrzucenie zapisu. Przed ręcznym przenoszeniem zarządzanych logów zatrzymaj hub.

Dostarczone jednostki systemd kierują stderr do journald. Retencję trwałego dziennika określa na hoście `SystemMaxUse`, a retencję dziennika w pamięci `RuntimeMaxUse`. journald ustawia ograniczone wartości domyślne obu parametrów. Przy uruchomieniu poza systemd ustaw retencję pliku lub kolektora, do którego przekierowujesz stderr. [Retencja journald](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html)

## Stan wyjść i diagnostyka fatalna

`Logger::sink_snapshot()` zwraca osobne stany i nasycające się liczniki 64-bitowe wyjść. `disabled` oznacza wyjście wyłączone w konfiguracji. `healthy` oznacza, że wyjście się otworzyło lub potwierdziło ostatni zapis. `degraded` oznacza, że po błędzie wyjście tekstowe spróbuje zapisać kolejny rekord. `unavailable` oznacza błąd otwarcia, utratę procesu zapisującego lub zatrzymanie JSONL po błędzie I/O.

Liczniki obejmują kompletne rekordy oraz straty wynikające z przepełnienia kolejki, formatowania, zapisu, niedostępności wyjścia i zamykania. Rekord częściowy zwiększa zarówno `partial_records_total`, jak i `write_failed_total`. W sumie strat uwzględnij tylko `write_failed_total`. Licznik zamykania obejmuje wpisy zakolejkowane oraz rekord bez potwierdzenia po upływie terminu. Licznik niedostępności obejmuje wpisy wcześniej zakolejkowane oraz przekazane do niedostępnego wyjścia. Producent, który pomija generowanie zdarzenia dla nieaktywnego wyjścia, nie przekazuje rekordu do zliczenia.

Migawka obejmuje `suppressed_total`, `reported_total` i `undelivered_total` osobno dla połączeń, bezpieczeństwa i czatu. Pierwszy licznik zwiększa się, gdy budżet odrzuca zdarzenie. Pozostałe zliczają zdarzenia zawarte w potwierdzonych lub utraconych raportach. Logger zachowuje oczekującą sumę, dopóki może zakolejkować raport. Po trwałej utracie procesu zapisującego od razu dolicza do `undelivered_total` oczekujące i kolejne zdarzenia pominięte przez limit. Zamykanie również dolicza oczekujące zdarzenia, których raportu nie udało się zapisać. Filtrowanie poziomów i ograniczanie częstotliwości działają niezależnie od strat kolejki i zapisu.

Błąd pliku tekstowego jest zgłaszany na stderr. Sprawne wyjście JSONL otrzymuje także zdarzenia stanu tekstowego, w tym przy awarii samego stderr. Po zgłoszonej awarii pierwszy poprawny zapis może wygenerować komunikat o odzyskaniu sprawności. Powiadomienia o awarii pojawiają się w odstępach co najmniej pięciu sekund. Błędy otwarcia i zapisu JSONL są zgłaszane w miarę możliwości na stderr przy każdym poziomie logowania. Komunikaty o stanie wyjść mają stałą treść.

Błąd kończący start lub pracę huba trafia na stderr również przy `off`. Komunikat podaje ograniczoną, zlokalizowaną przyczynę lub numer błędu systemowego. Dla nieznanych wyjątków hub podaje ogólną przyczynę. Zapis awaryjny wznawia krótkie zapisy, ponawia EINTR i obsługuje przejściowy brak gotowości przez maksymalnie 25 ms. Wywołujący czeka łącznie do 100 ms, wliczając uruchomienie wątku, przygotowanie wyjścia i ewentualny zablokowany zapis. Awaria po krótkim zapisie może pozostawić niepełny wiersz. Opcjonalny rekord JSONL `hub_failed` ma oddzielne wyjście.

## Security — alpha-0.1.7

Limity przyjęć, ramek i termin częściowej ramki mają własne kategorie ostrzeżeń na pięć sekund. Bezczynność i termin TLS pozostają niezależne. Nowe typowane zamknięcia to security_quota i partial_frame_timeout; TLS zachowuje handshake_timeout. Stop dodaje Security stopped; rejected=N closed=N; znaczenia podaje [SECURITY.md](SECURITY.md). IP klientów nadal nie są logowane, mimo ich użycia w pamięci limitera.


## alpha-0.2.8

`login_ready`, `login_rejected`, `login_timeout`, `output_timeout`, `output_limit`, `write_error`: nowe stałe opcjonalne zdarzenia INFO, bez nicków, adresów i treści. Ostrzeżenia login/output timeout mają tłumaczenia US/PL i osobne budżety pięciosekundowe. Opisy statusów sieciowych pozostają angielskie. Zobacz [ADC_LOGIN.md](ADC_LOGIN.md).

## Prywatny dziennik huba (JSONL)

Instalator ustawia `DC24H_CONNECTION_LOG` na `<HUB_HOME>/logs/connections.jsonl`. Przy ręcznym uruchomieniu każdemu procesowi huba przypisz własny plik w katalogu kontrolowanym przez użytkownika usługi. Hub zakłada wyłączną blokadę na aktywny plik JSONL. Plik i jego kopia mają tryb `0600`. Zapis JSONL działa niezależnie od `--log-level` i `--log-connections`.

Każdy rekord ma czas UTC z dokładnością do milisekund w polu `timestamp`, nazwę `event` i `category`. Grupuj wpisy po `pid`, `run_id` i `connection_id`. Pole `pid` oznacza identyfikator procesu systemowego, a `run_id` rozróżnia uruchomienia huba wewnątrz tego procesu.

- `connection` rejestruje przyjęcie, odrzucenie i zamknięcie połączenia, negocjację TLS, logowanie i błędy. Zawiera adres i port, SID, deklarowany nick i klienta, rolę po zalogowaniu, kody błędów oraz liczniki ramek i bajtów. Liczniki `transport_*` dla ADCS obejmują rekordy TLS mierzone przez OpenSSL, a `received_bytes` i `sent_bytes` obejmują dane aplikacji.
- `adc` rejestruje odebrane ramki oraz pełne ramki przekazane do transportu, błędy parsera, keepalive, odrzucenia przez limity i zastosowane aktualizacje użytkowników. Zapis ramek obejmuje metadane komendy, długość, protokołowe SID i kod statusu. Dla czatu, wyszukiwania i negocjacji połączeń pole `outcome` podaje wynik obsługi. Pole `queued` zlicza kopie umieszczone w kolejce odbiorców. Dane przesyłane bezpośrednio między klientami omijają hub.
- `admin` obejmuje wyniki kick, mute, unmute, zadań moderacji i poleceń administracyjnych oraz przeładowania TLS. `api` zapisuje nazwę operacji lokalnego API, metodę i kod HTTP. `hub` rejestruje start, nasłuch, zamknięcie, zbiorcze liczniki i wyniki rejestracji w hubliście.

Na Linuksie i Windows zdarzenie `listener_ready` podaje rzeczywisty adres każdego nasłuchu ADC lub ADCS po uruchomieniu całego zestawu. Po błędzie operacji na gnieździe nasłuchującym `listener_failed` zapisuje skonfigurowany adres `local_endpoint`, `transport`, nazwę operacji `operation` i numeryczny kod błędu systemu `socket_error`.

Przy `handshake_timeout` pole `tls_timeout_stage` przyjmuje wartość `no_tls_bytes_read` lub `handshake_incomplete`. Przy rozłączeniu `terminal_cause` podaje przyczynę zamknięcia ustaloną dla sesji lub transportu. Pola `tls_close_notify_sent` i `tls_close_notify_received` odnotowują oba kierunki wymiany alertów zamknięcia. Pole `tls_error_kind` rozróżnia błędy `protocol`, `transport`, `unexpected_eof` oraz `internal`. Wpis `network_stopped` podsumowuje te błędy, odrzucenia przez limit negocjacji i zamknięcia bez alertu klienta. Dziennik tekstowy ogranicza częstotliwość ostrzeżeń o błędach połączeń.

Zapis ogranicza się do metadanych. Treści czatu, zapytań i wyników wyszukiwania, surowe ramki, hasła, tokeny, CID i protokołowy PID są pomijane. Każdy rekord ma do 64 KiB łącznie z końcowym LF. Kolejka rezerwuje 256 z 2048 miejsc dla zdarzeń spoza ruchu ADC i API. Rekord `records_dropped` z polem `count` podaje liczbę pominiętych wpisów. Plik korzysta z opisanej wyżej retencji. Częściowy zapis pozostawia niepełny rekord na dysku i zatrzymuje wyjście JSONL. Przy kolejnym starcie hub odmawia dopisywania do niepustego pliku zakończonego bez LF.
