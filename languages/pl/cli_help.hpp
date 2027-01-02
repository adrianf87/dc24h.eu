#pragma once

#include <string_view>

namespace dc24h::i18n::pl {
inline constexpr std::string_view help = R"HELP(Użycie: dc24h [--config PLIK] [--check-config | --check-database | --database-status | --migrate-database | --backup-database PLIK | --restore-database PLIK | --verify-database-backup PLIK]
              [--listen IPv4:port | [IPv6]:port | none] ...
              [--adcs-listen IPv4:port | [IPv6]:port | none] ...
              [--tls-cert ŁAŃCUCH.pem --tls-key KLUCZ.pem]
              [--max-connections N] [--max-sessions N] [--max-users N] [--idle-timeout SEKUNDY]
              [--log-level info|warning|error|off] [--log-file ŚCIEŻKA|-] [--language us|pl]
              [--log-connections on|off] [--log-chat on|off]
             [--max-per-ip N] [--accepts-per-minute N]
             [--frames-per-second N] [--max-invalid-frames N]
             [--tls-handshake-timeout SECONDS] [--partial-frame-timeout SECONDS]
             [--discard-timeout SECONDS]
        dc24h [--language us|pl] --help | --version
Kolejność: ustawienia domyślne, opcjonalny plik INI, nadpisania z CLI.
Ścieżki INI są względne do katalogu pliku; ścieżki CLI do katalogu roboczego.
Pierwszy jawny nasłuch usuwa domyślny TCP; listy CLI zastępują dany transport.
ADCS wymaga zgodnego łańcucha PEM i klucza; TLS >=1.2. Łącznie do 16 nasłuchów.
--check-config sprawdza ustawienia/TLS bez zajmowania portów i tworzenia logu.
Domyślnie: 127.0.0.1:1511, 1024 połączenia, 600 sekund bezczynności, info na stderr, us.
Limit połączeń to 1..65535. Limit bezczynności to 1..86400 sekund. Ustaw 0, aby zalogowani klienci mogli pozostać bezczynni.
Program dc24h.eu działa na pierwszym planie; stop przez SIGINT (Ctrl+C) lub SIGTERM.
Limity użytkowników/sesji: 1..65535, domyślnie 65535; obowiązuje też limit połączeń.
Domyślne limity: 128 klientów/IP, 256 przyjęć/IP/minutę, 1024 ramki/s/klienta,
512 błędnych ramek/klienta, 10 sekund dla TLS i niedokończonej ramki.
Działa logowanie gości ADC, publiczna lista oraz czat publiczny i prywatny.
Flagi MSG: PM określa SID odpowiedzi prywatnej; ME1 oznacza akcję w trzeciej osobie.
Hub wysyła systemowe powitanie IMSG po własnym INF klienta; klienci nie mogą nadawać IMSG.
Czat klientów sprawdza tekst UTF-8/NFC, własność SID źródła i gotowość sesji.
Anti-flood [chat]: 5 wiadomości/s (seria 10), 32768 bajtów tekstu/s (seria 131072).
Nadmiarowe B/D/E są odrzucane; odwracalny komunikat pojawia się najwyżej raz na sekundę.
Czat [chat]: max_text_bytes=16384; public_enabled=on, private_enabled=on,
actions_enabled=on, welcome_enabled=on. Przełączniki przyjmują tylko on/off.
welcome_message to literalny tekst INI UTF-8/NFC (do 4096 bajtów); ustawienia wymagają restartu.
Wyszukiwanie [search]: sprawdzana polityka startowa, limity liczby/bajtów i okien tokenów.
Działa routing SCH i DRES przez hub; UDP między klientami jest poza licznikami huba.
Uwierzytelnione API stanu pokazuje zbiorcze statystyki i efektywne ustawienia wyszukiwania.
Zmiana konfiguracji wymaga restartu; strona Search WebAdmin jest tylko do odczytu.
Transfer Core koordynuje sprawdzone DCTM do celu / ECTM do celu i nadawcy.
CTM wymaga aktywnego źródła TCP; protokół/port/token klienta są zachowane.
RCM kieruje żądanie pasywnego klienta do aktywnego TCP: D do celu / E do celu i nadawcy.
Wspólny Connection Router wybiera odbiorców CTM/RCM według życia gotowego SID, nigdy tokenu.
Możliwości klientów rozdzielają TCP4/TCP6; UDP i TLS huba nie nadają aktywności TCP.
Protokoły klientów: ADC/1.0 oznacza zwykły TCP, ADCS/1.0 wymaga TLS między klientami.
Hub zachowuje jawne żądania i tokeny błędów; TLS klientów jest niezależny od TLS huba.
Klienci zachowują protokół/token odpowiedzi CTM; hub nie podaje za nich portu.
Tokeny połączeń: 1..128 zdekodowanych bajtów NFC UTF-8; zachowane litery, spacje i ukośniki.
Transfery [transfers]: ctm_enabled, rcm_enabled, guest_initiate, guest_receive (on/off, domyślnie on).
allowed_protocols: any (domyślnie), none lub do 16 dokładnych nazw oddzielonych przecinkami.
Zmiany transferów wymagają restartu; API i WebAdmin pokazują efektywną politykę startową.
Limity transferów: request_rate/burst/byte_rate/byte_burst oraz incoming_rate/burst/byte_rate/byte_burst.
CTM/RCM współdzielą budżety nadawcy i odbiorcy; nadmiar jest pomijany, do 1 prywatnego powiadomienia/s.
Uprawnienia inicjowania źródła i odbioru celu są ponownie sprawdzane przed wysyłką.
Błędy STA klientów zachowują protokół/token; kierowany status fatalny nie zamyka sesji huba.
STA używa wspólnych ograniczonych kolejek; błędy pamięci walidacji/kolejki/zamykania są izolowane.
Korelacja oczekujących negocjacji i obsługa danych plików pozostają planowane.
Czat grupowy pozostaje planowany.
--show-configuration pokazuje bezpieczne ustawienia startowe JSON bez odczytu haseł i połączenia SQL.
Ustawienia bazy w sekcji INI [database]; domyślnie wyłączona.
--check-database sprawdza połączenie; --database-status odczytuje wersję/latest/pending/dirty.
--migrate-database stosuje uporządkowany katalog SQL; stan dirty wymaga interwencji operatora.
--backup-database PLIK zapisuje jedną spójną kopię tylko dla właściciela i usuwa niepełny plik po błędzie.
--restore-database PLIK wczytuje tę kopię do pustych tabel aplikacji tego samego schematu i nie migruje.
--verify-database-backup PLIK sprawdza natywne archiwum offline i podaje schemat, rozmiar i liczbę wierszy aplikacji.
--check-config nie łączy z MariaDB ani nie odczytuje pliku hasła.
Lokalne API: INI [api], domyślnie wyłączone; gniazdo Unix i prywatny token Bearer.
Tylko GET /api/v1/health i /api/v1/status. Brak operacji zmieniających stan.
Database Core: typowane parametry, ograniczone wyniki i transakcje RAII w wątku właściciela.
Błąd SQL/wyniku wymaga wycofania; utrata połączenia bez automatycznego ponawiania zapisów.
)HELP";
} // namespace dc24h::i18n::pl
