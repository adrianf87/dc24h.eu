# Moderacja na żywo — RC.2 Build 96

## Praca w Stage IV

- **Sesje online.** Wybierz bieżące połączenie. Możesz wysłać prywatne
  ostrzeżenie, rozpocząć 60-sekundową obserwację floodu, rozłączyć od razu
  lub z 20-sekundowym odliczaniem. Przy pomocy technicznej hub czeka
  do 90 sekund na nowe, gotowe połączenie tego samego konta. Owner może
  wskazać zatwierdzony hub zapasowy. Grupowe rozłączenie obejmuje maksymalnie
  pięć jawnie wybranych sesji, każdą z własnym wynikiem.
- **Historia kicków.** Filtruj według czasu, wykonawcy, źródła, kategorii i
  wyniku. Szczegóły pokazują ID instancji, sesję, wiadomość dla użytkownika
  oraz notatkę dostępną po sprawdzeniu uprawnienia. Status rozpoczęcia
  zamknięcia dotyczy połączenia z hubem. Dostarczenie wiadomości zależy
  od stanu kolejki i klienta.
- **Bany.** Przygotuj regułę z aktywnej sesji lub wskaż cel ręcznie.
  Podgląd pokazuje znormalizowany adres, prefiks i dopasowania w próbce
  najwyżej 64 połączeń. Obserwacja IP trwa najwyżej 10 minut lub kończy
  się po zliczeniu 4096 prób. Dla zapisanego bana sprawdź stan SQL,
  zastosowaną rewizję huba, inne pasujące reguły i ewentualnego następcę.
- **Decyzje.** Dostępne są krótkie przerwy dla konta lub CID, korekta przez
  zastąpienie rekordu, grupowy zapis do pięciu celów, podgląd importu,
  terminarz i kolejka przeglądów. Owner włącza drugą akceptację dla banów
  stałych, dłuższych niż 7 dni oraz prefiksów szerszych niż /24 dla IPv4
  lub /64 dla IPv6. SQL stosuje ten sam warunek przy zapisie z ADC.
- **Sprawy.** Można przekazać sprawę, dołączyć zdarzenia i odnotować
  rozstrzygnięcie. Zamknięte sprawy można archiwizować, a po podglądzie
  usunąć treść starszych notatek i odwołań. „Moje konto” pokazuje
  własne decyzje dla konta i umożliwia odwołanie oraz zapis na
  powiadomienia e-mail. Formularz publiczny przyjmuje odwołanie z numerem
  sprawy.
- **Dostęp.** Dyżur ogranicza kanał, zakres i czas uprawnień personelu.
  Ograniczenia funkcji konta obejmują czat publiczny, wiadomości prywatne
  lub zapytania wyszukiwania. Warunek czatowy może zacząć się po
  wygaśnięciu wskazanego bana konta. Wyjątek sieciowy Ownera dotyczy
  jednej reguły IP i wymaga uwierzytelnienia wskazanego konta przez ADCS.
  Pozostałe pasujące bany nadal uczestniczą w decyzji o dostępie.
  Po wygaśnięciu wyjątku hub ponownie sprawdza istniejące sesje według
  ostatniej pełnej polityki. Działa to również podczas awarii odczytu banów.

Nowe komendy ADC i ADCS obejmują `+warn`, `!kickcheck`, `!kickconfirm`,
`!kicklater`, `!kickcancel`, `!kickwatch`, `+kickpause` i `!modstatus`.
Składnię udostępnia `!help`. Natywna instalacja Build 96 stosuje migrację 15.
[Aktualizacja offline](SERVER_UPGRADE.md)

## Podstawy egzekwowania i instalacje wcześniejszych wersji

Rozszerzenie istniejącej usługi banów MariaDB, z migracją 0012 i rozszerzeniem grantów SQL wyłącznie na tabele banów i audytu. Zapisy API zachowują dotychczasowe uwierzytelnianie, dowód hasła i hierarchię.

- Typ `ip` obsługuje dokładny IPv4/IPv6 oraz CIDR, np. `192.0.2.0/24`, `2001:db8::/32`. Bity hosta są zerowane, /32 i /128 normalizowane do pojedynczego adresu. Klient IPv4 zapisany jako mapped IPv6 podlega regułom IPv4; mapped IPv6 w zapisie CIDR jest odrzucany. /0 obejmuje całą rodzinę adresów, również personel i współdzielony NAT. Limit 4096 aktywnych reguł pozostaje. Blokada stała ma pierwszeństwo, inaczej wygrywa najpóźniejsze wygaśnięcie.
- Od Build 88 przy włączonej bazie oddzielny wątek odczytu SQL sprawdza listę banów mniej więcej co sekundę. Zmiana budzi reaktor sieciowy, który zamyka pasujące sesje aktywne lub oczekujące i blokuje nowe połączenia. Po cofnięciu lub wygaśnięciu bana klient może połączyć się ponownie.
- Awaria odświeżania pozostawia ostatni poprawny katalog i zapisuje stałe ostrzeżenie w logu. Nowy ban może nie zostać zastosowany do czasu odzyskania SQL. Nie ponawiamy zapisów.
- Przy włączonej bazie `GET /api/v1/status` zawiera agregat `ban_refresh`: enabled, degraded, reads, failures, applied, sessions_closed, last_success_at (UTC Unix, 0 przed pierwszym poprawnym odczytem w tle). Liczniki są ciągami dziesiętnymi i zerują się przy restarcie. To stan odświeżania, nie potwierdzenie konkretnego bana.
- Stan `database.ban_scheduler` dotyczy zaplanowanych banów. Harmonogram może zgłaszać awarię, gdy katalog aktywnych banów nadal się odświeża. Hub rejestruje `ban_scheduler_unavailable` i `ban_scheduler_recovered` przy zmianie stanu.
- Od Build 88 odpowiedzi API serwisowego i Stage IV dotyczące banów zawierają `restart_required: false`. Udany zapis potwierdza zatwierdzenie transakcji w bazie. Stan odświeżania działającego huba jest widoczny w `ban_refresh`.
- `+kick` nadal działa na żywo. Dodano prywatny `POST /api/v1/stage4/kick`, dostępny przez uwierzytelniony WebAdmin. Wymaga sesji Owner/Administrator, tokena CSRF, potwierdzenia KICK, identyfikatora instancji procesu i numeru sesji docelowej. Reaktor ponownie sprawdza hierarchię i nie pozwala wyrzucić własnego konta ani równorzędnej/wyższej roli. Żądanie oczekuje w pojedynczym ograniczonym slocie, bez SQL w reaktorze. Instalator dodaje SELECT dla `dc24h_account_credentials`, `dc24h_emails`, `dc24h_sessions` oraz SELECT/INSERT/UPDATE dla `dc24h_bans` i `dc24h_audit_events`; starsza instalacja wymaga aktualizacji uprawnień.

## Komendy ADC/ADCS

- `+ban Nick [powód]` — ban stały, dla konta zarejestrowanego po ID konta, dla gościa po CID.
- `+tempban Nick 3600 [powód]` — ban na 3600 sekund (1–31536000).
- `+unban 42` — cofnięcie rekordu o ID 42, otrzymanego w prywatnym potwierdzeniu lub WebAdmin.
- Zamiast nicku można użyć `account:123`, `cid:<CID>`, `ip:192.0.2.0/24` lub `ip:2001:db8::/32`. Bany IP zachowują regułę permission-only. Nicki z odstępem wymagają użycia ID/CID.
- Operator, Administrator i Owner mogą banować; hierarchia kont i CID jest ponownie sprawdzana w SQL. Cofnięcie wymaga uprawnień i autorstwa albo wyższej rangi niż twórca. Komendy nie są rozsyłane jako publiczny czat. Nie wpisuj hasła w komendzie.
- Oddzielny wątek SQL obsługuje maksymalnie 32 oczekujące operacje, jedną na konto. Potwierdzenie zapisu nie oznacza jeszcze odświeżenia polityki; ban/unban egzekwowane są podczas najbliższego odświeżenia.

## Trwały audyt kicków

Migracja 14 przenosi wpisy kicków wprowadzone w v12 z `dc24h_audit_events` do `dc24h_live_kick_audit`. ADC i prywatne HTTP zapisują zamiar w SQL przed wykonaniem operacji przez reaktor, a następnie zapisują wynik. Przy nieznanym wyniku lub awarii pozostaje wpis `started`. Operator bazy może sprawdzić w tabeli kicków ID aktora, identyfikator sesji w obrębie procesu, czas i wynik. Hub bez bazy obsługuje kick w pamięci. Zastosuj migrację 14 i przyznaj hubowi oraz usłudze kont Stage IV uprawnienia `SELECT, INSERT, UPDATE (outcome)` do tabeli kicków. Instalator nadaje je zarządzanym kontom SQL. [Aktualizacja Build 86](SERVER_UPGRADE.md)

## Weryfikacja

Dodano testy modelu CIDR, aliasów IPv4, nakładania i wygaśnięcia, testy reaktora dla konta/CID/IP, zamykania i ponownego wejścia po cofnięciu, test procesu z MariaDB dla nowego/cofniętego bana bez restartu oraz testy parsera WebAdmin. Wymagane pozytywne CI dla dokładnego commitu; nie jest to zgoda na produkcję.

Przed downgrade cofnij aktywne bany CIDR albo przywróć zgodną zweryfikowaną kopię bazy. Starszy kod odrzuca nieobsługiwane aktywne wpisy CIDR przy starcie.
