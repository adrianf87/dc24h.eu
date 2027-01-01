#pragma once
#include <array>
#include <string_view>

namespace dc24h::i18n::pl {
inline constexpr std::array<std::string_view, 278> messages{{
    "Nieprawidłowe dane blokady",
    "Odmowa uprawnień do blokady",
    "Nieaktualna rewizja blokady",
    "Nie znaleziono celu blokady",
    "Blokady wymagają aktualnego zgodnego schematu",
    "Nieprawidłowy zapis blokady",
    "Osiągnięto limit aktywnych blokad",
    "Dostęp zablokowany",
    "Wczytano politykę blokad",

    "Wyrzucono z huba",
    "Wyrzucono użytkownika",
    "Odmowa wyrzucenia",
    "Odmowa wyrzucenia; użyj +kick <nick> [powód]",

    "Nieprawidłowe polecenie administracyjne",
    "Odmowa polecenia administracyjnego",
    "Nieaktualna rewizja konta administracyjnego",
    "Nie znaleziono konta administracyjnego",
    "Usługa administracyjna jest niedostępna",
    "Nieznany wynik zapisu administracyjnego",

    "Utworzono właściciela huba",
    "Zapisano poświadczenie ADC pingera",
    "Przekazano własność huba",
    "Nieznany wynik przekazania własności; sprawdź bazę przed ponowieniem",
    "Odmowa operacji właściciela",
    "Nieznany wynik zapisu hasła ADC. Sprawdź bazę przed ponowieniem.",
    "Odmowa zapisu hasła ADC",

    "Niepoprawna konfiguracja uprawnień ról",
    "Niepoprawna konfiguracja uwierzytelniania ADC",
    "Niepoprawne dane poświadczenia ADC",
    "Niepoprawne potwierdzenie hasła konta przy zapisie hasła ADC",
    "Poświadczenie ADC zostało już zapisane",
    "Poświadczenie ADC wymaga powiązania tożsamości konta",
    "Uwierzytelnianie ADC wymaga zgodnego aktualnego schematu bazy",
    "Niepoprawne zapisane poświadczenie lub tożsamość ADC",
    "Błąd operacji kryptograficznej poświadczenia ADC",
    "Hasło ADC musi różnić się od hasła konta",
    "Uwierzytelnianie ADC nie powiodło się",
    "Włączono uwierzytelnianie kont ADC",
    "Uwierzytelnianie ADC wymaga bazy, prywatnego klucza i zgodnych portów nasłuchu",
    "Klucz uwierzytelniania ADC wymaga oddzielnego prywatnego pliku",
    "Niepoprawny katalog migracji bazy danych",
    "Migracja bazy danych wymaga interwencji operatora",
    "Niezgodny schemat metadanych migracji bazy danych",
    "Wersja schematu bazy danych=",
    "Połączenie z bazą danych nie nadaje się do użycia",
    "Naruszenie ograniczenia bazy danych",
    "Konflikt transakcji bazy danych",
    "Przekroczono limit operacji bazy danych",
    "Niepoprawny stan transakcji bazy danych",
    "Połączenie z bazą danych użyte z innego wątku",

    "Przełączniki transferów muszą mieć wartość on lub off",
    "Czat zdarzenie=",
    "Pominięte zdarzenia logu czatu=",
    "Niepoprawna polityka czatu",
    "Niepoprawna wiadomość powitalna czatu",
    "Niepoprawne limity anti-flood czatu",
    "Niepoprawne limity anti-flood wyszukiwania",
    "Niepoprawne limity okien tokenów wyszukiwania",
    "Użytkownicy zakończeni; online=",
    "Uruchamianie dc24h.eu ",
    "Core działa",
    "Zatrzymywanie Core",
    "Core zatrzymany po błędzie sieci",
    "Core zatrzymany",
    "Odebrano SIGINT; żądanie zatrzymania",
    "Odebrano SIGTERM; żądanie zatrzymania",
    "Sieć nasłuchuje na ",
    "ADCS nasłuchuje na ",
    "Sieć zatrzymana; wszystkie gniazda TCP zamknięte; accepted=",
    "ADC zatrzymany; frames=",
    "ADCS zatrzymany; handshakes=",
    "Limit zasobów TCP accept; ponowienie za sekundę",
    "Limit zasobów TCP epoll; ponowienie za sekundę",
    "Błąd nasłuchu TCP",
    "Nieprawidłowe argumenty: ",
    ". Użyj dc24h --language pl --help.\n",
    "Nieznany język (użyj us lub pl)",
    "Nieznana opcja",
    "Brak wartości opcji",
    "Maksymalnie 16 nasłuchów",
    "Wartość liczbowa poza dozwolonym zakresem",
    "Nasłuch ADCS wymaga certyfikatu TLS i klucza prywatnego; łącznie maksymalnie 16 nasłuchów",
    "ADCS wymaga --tls-cert i --tls-key",
    "Nasłuch ADCS wymaga certyfikatu TLS i klucza prywatnego",
    "Nie można utworzyć kontekstu TLS",
    "Nie można ustawić zakresu wersji TLS",
    "Nie można wczytać łańcucha certyfikatów TLS",
    "Nie można wczytać klucza prywatnego TLS",
    "Certyfikat TLS i klucz prywatny nie pasują do siebie",
    "Certyfikat TLS nie jest ważny w chwili uruchomienia",
    "Certyfikat TLS nie jest poprawnym certyfikatem końcowym serwera",
    "Podpis certyfikatu TLS jest zbyt słaby",
    "Klucz publiczny certyfikatu TLS jest zbyt słaby",
    "Użycie klucza certyfikatu TLS nie pozwala na nasłuch huba",
    "Certyfikat TLS nie jest uprawniony do uwierzytelnienia serwera",
    "Nie można ustawić polityki szyfrów TLS",
    "Nie można utworzyć połączenia TLS",
    "Nie można przypisać gniazda TLS",
    "Oczekiwano IPv4:port lub [IPv6]:port",
    "Port nasłuchu musi być liczbą całkowitą od 0 do 65535",
    "Adres nasłuchu musi być numerycznym adresem IPv4 lub IPv6",
    "Dla adresu IPv4 mapowanego w IPv6 użyj nasłuchu IPv4",
    "Nawiasów używaj wyłącznie dla nasłuchu IPv6",
    "Konfiguracja poprawna (bez zajmowania portów i otwierania logu)\n",
    "Sprawdzenie konfiguracji nie powiodło się: ",
    "Błąd uruchomienia: ",
    "Błąd huba: ",
    "Nieoczekiwany błąd procesu",
    "Błąd systemu operacyjnego",
    "Nie można skonfigurować obsługi SIGPIPE",
    "Błąd oczekiwania na sygnał zakończenia",
    "Nie można przypisać gniazda nasłuchu TCP",
    "Nie można utworzyć epoll",
    "Nie można wznowić nasłuchów TCP",
    "Nieprawidłowy profil huba",
    "Nieprawidłowy zapisany profil huba",
    "Niekompletny zapisany profil huba",
    "Nieoczekiwana zawartość zapisanego profilu huba",
    "Nie można odczytać prywatnego pliku hasła bazy danych",
    "Certyfikat TLS nie zawiera wymaganego wpisu DNS SAN",
    "Nie można zainicjować weryfikacji łańcucha TLS",
    "Łańcuch certyfikatów TLS nie jest zaufany",
    "Nie można wygenerować identyfikatora instancji moderacji",
    "Nieprawidłowa wartość liczbowa konfiguracji",
    "Poziom logowania musi być info, warning, error lub off",
    "Pusta ścieżka konfiguracji",
    "Ścieżka konfiguracji jest za długa",
    "Ścieżka konfiguracji musi wskazywać plik",
    "Niedozwolony znak sterujący w ścieżce",
    "Nie można rozwiązać skonfigurowanej ścieżki",
    "none nie można łączyć z adresami nasłuchu",
    "Nieprawidłowa lista nasłuchów",
    "Nieprawidłowy adres nasłuchu",
    "Powtórzony adres i port nasłuchu",
    "Nasłuch na wszystkich adresach koliduje z innym nasłuchem",
    "Nie można otworzyć konfiguracji (wymagany zwykły plik bez dowiązania symbolicznego)",
    "Konfiguracja musi być zwykłym plikiem o wielkości do 64 KiB",
    "Błąd odczytu konfiguracji",
    "Plik konfiguracji przekracza 64 KiB",
    "Konfiguracja musi być zapisana jako UTF-8 bez znaków sterujących",
    "Konfiguracja zawiera niepoprawne UTF-8 lub niedozwolone znaki formatujące",
    "Ścieżka zawiera niepoprawne UTF-8 lub niedozwolone znaki formatujące",
    "Niedozwolone znaki formatujące w wartości konfiguracji",
    "Ścieżka konfiguracji zmieniła się podczas odczytu",
    "Nieprawidłowe limity nasłuchów lub połączeń",
    "ADCS wymaga nasłuchu, certyfikatu i klucza prywatnego",
    "Nieprawidłowy poziom logowania",
    "Log nie może wskazywać plików konfiguracji ani danych dostępowych",
    "Log tekstowy, dziennik połączeń i ich kopie wymagają osobnych ścieżek",
    "MOTD wymaga osobnego pliku z treścią publiczną",
    "Ścieżki blokady, kopii zapasowej i kopii cofania konfiguracji są zarezerwowane",
    "Nie można rozwiązać ścieżki pliku konfiguracji",
    "Nieprawidłowy wiersz konfiguracji ",
    "Nieprawidłowa sekcja w wierszu ",
    "Nieznana sekcja konfiguracji w wierszu ",
    "Oczekiwano sekcji i klucz=wartość w wierszu ",
    "Powtórzony klucz konfiguracji w wierszu ",
    "Nieprawidłowy lub nieznany klucz/wartość konfiguracji w wierszu ",
    "Podaj --config tylko raz ze ścieżką pliku",
    "Podaj --backup-database tylko raz",
    "Podaj --restore-database tylko raz",
    "Podaj --verify-database-backup tylko raz",
    "Pomocy/wersji nie można łączyć z opcjami operacyjnymi",
    "Nie można otworzyć skonfigurowanego pliku logu",
    "Nie można uruchomić procesu zapisu logu",
    "Nie można odczytać metadanych pliku logu",
    "Nie można sprawdzić ścieżki chronionej przed zapisem logu",
    "Log musi wskazywać zwykły plik z jednym dowiązaniem",
    "Plik logu musi być prywatny",
    "Plik logu zmienił się podczas otwierania",
    "Katalog logu zmienił się podczas otwierania",
    "Dziennik JSONL połączeń jest niedostępny przy uruchomieniu",
    "Wyłączono dziennik JSONL połączeń po błędzie wejścia/wyjścia",
    "Wyłączono dziennik JSONL po zapisaniu części rekordu",
    "Błąd zapisu logu tekstowego",
    "Przywrócono zapis logu tekstowego",
    "Pominięte rekordy kolejki logów=",
    "Ustawienia startowe: adc_listeners=",
    "Połączenie id=",
    "Pominięte zdarzenia połączeń: suppressed=",
    "Zapis bezpieczeństwa=",
    "Pominięte zapisy bezpieczeństwa=",
    "Odrzucono nieprawidłową ramkę ADC; treść pominięta",
    "Osiągnięto limit połączeń; nadmiarowy klient odrzucony",
    "Nie udało się utworzyć sesji ADCS; klient odrzucony",
    "Błąd negocjacji ADCS; połączenie zamknięte",
    "Błąd komunikacji z klientem; połączenie zamknięte",
    "Przekroczono czas negocjacji ADCS; połączenie zamknięte",
    "Zamknięto bezczynne połączenie",
    "Logowanie połączeń musi być on lub off",
    "Nieprawidłowe limity bezpieczeństwa",
    "Security zatrzymany; rejected=",
    "Osiągnięto limit przyjęć lub oczekujących logowań; klient odrzucony",
    "Osiągnięto limit ramek; połączenie zamknięte",
    "Osiągnięto limit tempa prób przyjęcia; nasłuch chwilowo wstrzymany",
    "Osiągnięto limit tempa rozpoczęcia negocjacji ADCS; klient odrzucony",
    "Historia przyjęć jest pełna; klient odrzucony",
    "Osiągnięto limit tempa danych wejściowych; połączenie zamknięte",
    "Wyczerpano budżet pracy parsera; połączenie zamknięte",
    "Przekroczono czas niedokończonej ramki; połączenie zamknięte",
    "Nieprawidłowe ustawienia bazy danych",
    "Nie można odczytać prywatnego pliku hasła bazy danych",
    "Baza danych jest wyłączona",
    "Nie udało się zainicjować bazy danych",
    "Nie udało się ustawić opcji bazy danych",
    "Połączenie z bazą danych nie powiodło się",
    "Nie udało się ustawić kodowania bazy danych",
    "Sprawdzenie połączenia z bazą danych nie powiodło się",
    "Wykonanie instrukcji bazy danych nie powiodło się",
    "Nieprawidłowy format wyniku bazy danych",
    "Migracja bazy danych nie powiodła się",
    "Blokada migracji bazy danych jest niedostępna",
    "Nie można potwierdzić zwolnienia blokady migracji bazy danych",
    "Niezgodna historia migracji bazy danych",
    "Operacje bazy i sprawdzenie konfiguracji wykluczają się",
    "Zastosowane migracje bazy danych=",
    "Połączenie z bazą danych poprawne\n",
    "Połączono z bazą danych",
    "Połączenie z bazą danych jest niedostępne",
    "Przywrócono połączenie z bazą danych",
    "Harmonogram blokad jest niedostępny",
    "Przywrócono harmonogram blokad",
    "Odświeżanie kont ADC jest niedostępne. Zawieszono dostęp zarejestrowanych użytkowników",
    "Przywrócono odświeżanie kont ADC",
    "Ta kompilacja nie obsługuje bazy danych",
    "Kopia bazy danych odrzucona",
    "Kopia bazy danych opublikowana, synchronizacja katalogu nie powiodła się",
    "Kopia bazy danych opublikowana, usunięcie nazwy tymczasowej nie powiodło się",
    "Zapisano kopię bazy danych, bajty=",
    "Przywrócono kopię bazy danych, wiersze=",
    "Zweryfikowano kopię bazy danych, schemat=",
    "Nieznany wynik zapisu bazy danych; sprawdź bazę przed ponowieniem",
    "Nieprawidłowe ustawienia lokalnego API",
    "Nie można odczytać prywatnego pliku tokena API",
    "Token API musi zawierać 64 znaki szesnastkowe",
    "Gniazdo API wymaga prywatnego katalogu właściciela",
    "Ścieżka gniazda API już istnieje lub jest niedostępna",
    "Nie można utworzyć lokalnego gniazda API",
    "Nie można przypisać lokalnego gniazda API",
    "Nie można sprawdzić lokalnego gniazda API",
    "Nie można nasłuchiwać na lokalnym gnieździe API",
    "Błąd wątku lokalnego API",
    "Wątek lokalnego API wznowił pracę",
    "Przeładowano token lokalnego API",
    "Token lokalnego API jest niedostępny",
    "Lokalne API nasłuchuje",
    "Lokalne API można uruchomić tylko raz",
    "Gniazdo API nie może wskazywać plików konfiguracji ani danych dostępowych",
    "Upłynął czas logowania ADC; połączenie zamknięte",
    "Wysyłanie ADC zatrzymane; połączenie zamknięte",
    "Limit negocjacji przekroczony; połączenie zamknięte",
    "Limit weryfikacji tożsamości przekroczony; połączenie zamknięte",
    "Wyczerpano identyfikatory sesji; klient odrzucony",
    "Nieprawidłowe limity użytkowników/sesji",
    "Osiągnięto limit sesji użytkowników; nadmiarowy klient odrzucony",
    "Niepoprawne limity anti-flood transferów",
    "Skonfiguruj tylko jeden plik profilu huba",
    "Profil huba wymaga oddzielnego pliku",
    "Ustawienia listy hubów wymagają oddzielnego pliku",
    "Wybierz jeden format rejestracji listy hubów",
    "Nieoczekiwana sekcja w ustawieniach listy hubów",
    "Nieprawidłowy zapisany kod języka huba",
    "Powtórzony zapisany klucz limitu użytkowników",
    "Nieprawidłowy zapisany klucz limitu użytkowników",
    "Nieprawidłowa jednostka rozmiaru udostępniania",
    "Nieprawidłowy rozmiar udostępniania",
    "Rozmiar udostępniania jest poza zakresem",
    "Nieprawidłowy limit użytkowników",
    "Brak limitu użytkowników",
    "Nieprawidłowa witryna listy hubów",
    "Nieprawidłowy harmonogram listy hubów lub adres publiczny",
    "Nieprawidłowe publiczne metadane listy hubów",
    "Nieprawidłowy adres wpisu listy hubów",
    "Nieprawidłowy lub powtórzony cel listy hubów",
    "Najpierw usuń wpisy listy hubów powyżej nowego limitu",
    "Nieprawidłowy port listy hubów",
    "Brak adresu wpisu listy hubów",
    "Nie można odczytać prywatnego pliku danych dostępowych",
}};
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
