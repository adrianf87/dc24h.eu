# Logowanie — alpha-0.1.6

**Etap dostarczony w alpha-0.3.12:** [Limits](LIMITS.md) dodaje konfigurowalne limity sesji/użytkowników wspólne dla ADC/ADCS, ograniczone limitem połączeń. SessionManager transakcyjnie sprawdza pojemność; LoginHub odrzuca pełny rejestr przed przygotowaniem powitania/listy przez ISTA 211 i własne IQUI. Rezerwacje closing liczą się aż do sprzątania. Starsze opisy zachowują zakres historyczny.

**Etap dostarczony w alpha-0.2.10:** [Bezpieczeństwo negocjacji](NEGOTIATION_SECURITY.md) dodaje limity oczekujących sesji, łączne budżety wejścia do gotowości i wspólne limity prób przed INF/Tiger. Opisy historyczne poniżej zachowują pierwotny zakres.

**Etap dostarczony w alpha-0.2.9:** [STA/QUI](ADC_STATUS.md) dodaje walidację semantyki statusów/rozłączeń, kontrolowany routing B/D/E/F, dokładniejsze błędy i ograniczone końcowe ISTA/własne IQUI. Opisy historyczne poniżej zachowują zachowanie pierwotnych wersji.

`dc24h_logging` zapisuje wiersze UTC przez ograniczoną kolejkę asynchroniczną na stderr lub do zwykłego pliku append. Błędy zapisu działają best effort. Logger musi żyć dłużej niż wywołujący; przed zniszczeniem zakończ i dołącz wszystkie wątki. Domyślne komunikaty są US, opcjonalnie PL z katalogów. Dane protokołu i klucze zdarzeń nie są tłumaczone. Ta poprawka usuwa historyczne blokowanie producentów z alpha-0.1; starsze opisy wydań pozostają historyczne.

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

`--log-file -` wybiera stderr. Prawa, aliasy, ścieżki względne i pierwszeństwo INI/CLI opisuje [CONFIGURATION.md](CONFIGURATION.md). Nowy plik ma tryb `0600`. Istniejący plik jest dopisywany tylko wtedy, gdy ma już tryb `0600`, należy do tego użytkownika i ma jedno dowiązanie. Zobacz [Bezpieczeństwo logów](LOGGING_SECURITY.md). Plik jest otwierany/sprawdzany także przy `off`. Katalogi nie powstają automatycznie.

## Zdarzenia połączeń i prywatność

Wpisy INFO dla klientów wymagają `connections=on` lub `--log-connections on` oraz poziomu `info`; domyślnie są wyłączone. Rekord zawiera tylko wewnętrzny token, transport i stałą nazwę zdarzenia:

```text
2026-11-09T00:00:00Z [INFO] Połączenie id=2 transport=ADCS event=tls_ready
```

Enum `ConnectionEvent` dopuszcza accepted, peer_closed, tls_ready, tls_handshake_failed, tls_closed, tls_read_error, tcp_read_error, socket_error, idle_timeout, handshake_timeout, shutdown, security_quota i partial_frame_timeout. API przyjmuje enum, liczbowe ID i flagę TLS, bez dowolnego tekstu zdarzenia. ID jest tymczasowe i lokalne dla procesu, nie oznacza uwierzytelnionego konta. Negocjacja TLS nie oznacza logowania ADC. Zdarzenie `tls_closed` oznacza odebranie powiadomienia o zamknięciu TLS od klienta.

Rekordy nie otrzymują adresów/portów klientów, nicków, CID/PID, hashy PAS ani treści ramek. Gotowość nasłuchu nadal podaje jawny lokalny adres bind. Podsumowanie startu zawiera liczby nasłuchów, limity, timeout i stan logowania połączeń, bez ścieżek INI/logu/klucza. Wywołujący ogólne info/warning/error także musi pomijać sekrety: oczyszczanie nie usuwa dowolnych poufnych tekstów.

## Limity i duży ruch

Logger emituje do 64 zdarzeń połączeń w jednym oknie sekundy zegara monotonicznego, wspólnym dla klientów i transportów. Okno zaczyna pierwszy wpis i odnawia się przy następnym zdarzeniu. Nie jest to okno kroczące, więc granica sąsiednich okien dopuszcza większy chwilowy ruch. Nadmiar zdarzeń jest zliczany bez ich kolejkowania; jeden WARN podaje liczbę przy odnowieniu okna lub zatrzymaniu. Wspólna kolejka wyjściowa mieści maksymalnie 256 ograniczonych rekordów; przy wolnym odbiorniku kolejne wpisy są pomijane, a po wznowieniu zapisu pojawia się osobne ostrzeżenie z liczbą. Liczniki nasycają się przy uint64 max. Historia nie jest pełnym audytem.

Reaktor sieci osobno emituje najwyżej jedno ostrzeżenie na pięć sekund dla każdej kategorii: błędne ramki (także ucięty EOF), limit połączeń, zwykła bezczynność, błąd tworzenia/negocjacji TLS, termin negocjacji oraz I/O klienta. Kategorie są niezależne: limit nie tłumi ostrzeżenia o bezczynności. Pominięte ostrzeżenia nie mają kolejki ani osobnych raportów; zbiorcze liczniki parsera/sieci pozostają dostępne przy stopie INFO. Błędy accept/watch zachowują sekundową przerwę nasłuchu. Bezpośrednie wywołania warning/error loggera nie mają globalnego limitu.

Treść rekordu ma do 1024 bajtów razem ze znacznikiem `...[truncated]`, poza prefiksem czasu/poziomu i końcowym LF. Wejście jest ograniczane przed tłumaczeniem, bez kopiowania dowolnie dużego widoku. utf8proc zamienia błędne bajty, znaki Cc/Cf (m.in. ESC, CR/LF/NUL i sterowanie bidi), separatory wiersza/akapitu na `?`. Pozostały tekst, w tym polski i emoji, zachowuje UTF-8. Ucięcie zachowuje granice kodów znaków, ale niekoniecznie całych grafemów. Źródło: [utf8proc](https://juliastrings.github.io/utf8proc/doc/utf8proc_8h.html).

## Ograniczenia operacyjne

Reaktor formatuje i kolejkuje ograniczone wpisy. Osobny wątek zapisuje plik lub stderr poza blokadą producenta. Ponawia przerwane zapisy i wznawia krótkie zapisy od pozostałych bajtów. Po niepełnym rekordzie tekstowym kolejny poprawny wpis zaczyna się w nowym wierszu. Błąd otwarcia skonfigurowanego pliku tekstowego przerywa start huba.

Na opróżnienie kolejek podczas zamykania przeznaczona jest jedna sekunda. Wątek sprawdza termin pomiędzy wywołaniami systemowymi. Wywołanie `write()` do zwykłego pliku, które już zablokowało się w jądrze, może przekroczyć ten budżet. Nagłe zakończenie procesu może utracić kolejkę. Blokujące `Logger::flush()` wywołuj poza reaktorem. [Testowanie](TESTING.md)

## Stan wyjść i diagnostyka fatalna

`Logger::sink_snapshot()` zwraca osobne stany oraz nasycające się liczniki 64-bitowe wyjścia tekstowego i JSONL. `disabled` oznacza celowo wyłączone wyjście. `healthy` oznacza gotowość do zapisu. `degraded` oznacza błąd zapisu tekstowego, po którym wątek spróbuje zapisać kolejny rekord. `unavailable` oznacza, że skonfigurowanego wyjścia nie udało się otworzyć albo zapis JSONL zatrzymał się po błędzie.

Liczniki obejmują kompletne rekordy oraz straty wynikające z przepełnienia kolejki, błędów formatowania lub zapisu, niedostępności wyjścia i zamykania. Rekord częściowy zwiększa zarówno `partial_records_total`, jak i `write_failed_total`. W sumie strat uwzględnij tylko `write_failed_total`. Licznik zamykania obejmuje odrzucone po terminie wpisy z kolejki i próby zakończone przed zapisaniem pierwszego bajtu. Licznik niedostępności obejmuje wpisy już zakolejkowane oraz przekazane do niedostępnego wyjścia. Producent, który pomija generowanie zdarzenia dla nieaktywnego wyjścia, nie przekazuje rekordu do zliczenia. Filtrowanie poziomów i ograniczanie częstotliwości zdarzeń działają niezależnie od tych liczników. Migawka C++ zawiera stany i liczby.

Błąd pliku tekstowego jest zgłaszany na stderr. Sprawne wyjście JSONL otrzymuje także zdarzenia stanu tekstowego, w tym przy awarii samego stderr. Po zgłoszonej awarii pierwszy poprawny zapis może wygenerować komunikat o odzyskaniu sprawności. Powiadomienia o awarii pojawiają się w odstępach co najmniej pięciu sekund. Błędy otwarcia i zapisu JSONL są zgłaszane w miarę możliwości na stderr przy każdym poziomie logowania. Komunikaty o stanie wyjść mają stałą treść.

Błąd kończący start lub pracę huba trafia na stderr również przy `off`. Komunikat podaje ograniczoną, zlokalizowaną przyczynę lub numer błędu systemowego. Dla nieznanych wyjątków hub podaje ogólną przyczynę. Awaryjny zapis do potoków i gniazd jest nieblokujący. Jeśli stderr jest plikiem, proces czeka do 25 ms na oddzielną próbę zapisu. Opcjonalny rekord JSONL `hub_failed` jest niezależny od zapisu na stderr.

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

Przy `handshake_timeout` pole `tls_timeout_stage` przyjmuje wartość `no_tls_bytes_read` lub `handshake_incomplete`. Przy rozłączeniu `terminal_cause` podaje przyczynę zamknięcia ustaloną dla sesji lub transportu. Pola `tls_close_notify_sent` i `tls_close_notify_received` odnotowują oba kierunki wymiany alertów zamknięcia. Pole `tls_error_kind` rozróżnia błędy `protocol`, `transport`, `unexpected_eof` oraz `internal`. Wpis `network_stopped` podsumowuje te błędy, odrzucenia przez limit negocjacji i zamknięcia bez alertu klienta. Dziennik tekstowy ogranicza częstotliwość ostrzeżeń o błędach połączeń.

Zapis ogranicza się do metadanych. Treści czatu, zapytań i wyników wyszukiwania, surowe ramki, hasła, tokeny, CID i protokołowy PID są pomijane. Kolejka rezerwuje 256 z 2048 miejsc dla zdarzeń spoza ruchu ADC i API. Rekord `records_dropped` z polem `count` podaje liczbę pominiętych wpisów. Przy 16 MiB hub sprawdza, czy aktywna ścieżka nadal wskazuje otwarty plik, i przenosi go pod zarezerwowaną ścieżkę `.1`. Przed zastąpieniem istniejącej kopii sprawdza jej typ, właściciela, uprawnienia i liczbę dowiązań. Częściowy zapis pozostawia niepełny rekord na dysku i zatrzymuje wyjście JSONL. Przy kolejnym starcie hub odmawia dopisywania do niepustego pliku zakończonego bez LF. Dziennik ma charakter diagnostyczny, a retencję ogranicza rotacja.
