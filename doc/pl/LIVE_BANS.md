# Bany na żywo — kandydat RC.1 Build 22

Rozszerzenie istniejącej usługi banów MariaDB, z migracją 0012 i rozszerzeniem grantów SQL wyłącznie na tabele banów i audytu. Zapisy API zachowują dotychczasowe uwierzytelnianie, dowód hasła i hierarchię.

- Typ `ip` obsługuje dokładny IPv4/IPv6 oraz CIDR, np. `192.0.2.0/24`, `2001:db8::/32`. Bity hosta są zerowane, /32 i /128 normalizowane do pojedynczego adresu. Klient IPv4 zapisany jako mapped IPv6 podlega regułom IPv4; mapped IPv6 w zapisie CIDR jest odrzucany. /0 obejmuje całą rodzinę adresów, również personel i współdzielony NAT. Limit 4096 aktywnych reguł pozostaje. Blokada stała ma pierwszeństwo, inaczej wygrywa najpóźniejsze wygaśnięcie.
- Przy włączonej bazie oddzielny wątek SQL tylko do odczytu pobiera kompletną spójną migawkę, standardowo co dwie sekundy plus opóźnienie SQL i reaktora. Wyłącznie reaktor wymienia niezmienną politykę i zamyka pasujące sesje aktywne lub oczekujące. Nowe połączenia są blokowane. Cofnięcie wpisu działa przez tę samą ścieżkę; klient musi połączyć się ponownie.
- Awaria odświeżania pozostawia ostatni poprawny katalog i zapisuje stałe ostrzeżenie w logu. Nowy ban może nie zostać zastosowany do czasu odzyskania SQL. Nie ponawiamy zapisów.
- Przy włączonej bazie `GET /api/v1/status` zawiera agregat `ban_refresh`: enabled, degraded, reads, failures, applied, sessions_closed, last_success_at (UTC Unix, 0 przed pierwszym poprawnym odczytem w tle). Liczniki są ciągami dziesiętnymi i zerują się przy restarcie. To stan odświeżania, nie potwierdzenie konkretnego bana.
- Dotychczasowe API serwisowe i Stage IV nadal zwracają `restart_required: true`, ponieważ osobna usługa kont nie potwierdza wczytania konkretnego zapisu i może współpracować ze starszym hubem. W sprawnym Build 22 samo odświeżanie nie wymaga restartu. Jeśli egzekwowania nie można potwierdzić, pozostaje procedura serwisowa i restart.
- `+kick` nadal działa na żywo. Dodano prywatny `POST /api/v1/stage4/kick`, dostępny przez uwierzytelniony WebAdmin. Wymaga sesji Owner/Administrator, aktualnego hasła, potwierdzenia KICK, identyfikatora instancji procesu i numeru sesji docelowej. Reaktor ponownie sprawdza hierarchię i nie pozwala wyrzucić własnego konta ani równorzędnej/wyższej roli. Żądanie oczekuje w pojedynczym ograniczonym slocie, bez SQL w reaktorze. Instalator dodaje SELECT dla `dc24h_account_credentials`, `dc24h_emails`, `dc24h_sessions` oraz SELECT/INSERT/UPDATE dla `dc24h_bans` i `dc24h_audit_events`; starsza instalacja wymaga aktualizacji uprawnień.

## Komendy ADC/ADCS

- `+ban Nick [powód]` — ban stały, dla konta zarejestrowanego po ID konta, dla gościa po CID.
- `+tempban Nick 3600 [powód]` — ban na 3600 sekund (1–31536000).
- `+unban 42` — cofnięcie rekordu o ID 42, otrzymanego w prywatnym potwierdzeniu lub WebAdmin.
- Zamiast nicku można użyć `account:123`, `cid:<CID>`, `ip:192.0.2.0/24` lub `ip:2001:db8::/32`. Bany IP zachowują regułę permission-only. Nicki z odstępem wymagają użycia ID/CID.
- Operator, Administrator i Owner mogą banować; hierarchia kont i CID jest ponownie sprawdzana w SQL. Cofnięcie wymaga uprawnień i autorstwa albo wyższej rangi niż twórca. Komendy nie są rozsyłane jako publiczny czat. Nie wpisuj hasła w komendzie.
- Oddzielny wątek SQL obsługuje maksymalnie 32 oczekujące operacje, jedną na konto. Potwierdzenie zapisu nie oznacza jeszcze odświeżenia polityki; ban/unban egzekwowane są podczas najbliższego odświeżenia.

## Trwały audyt kicków

Migracja `0012_live_kick_audit.sql` rozszerza istniejącą tabelę `dc24h_audit_events` o akcję `users.kick`, typ celu `session` i wyniki `started`, `succeeded`, `failed`. ADC i prywatne HTTP najpierw zapisują zamiar w SQL, następnie reaktor wykonuje operację i wynik jest zapisywany. Przy nieznanym wyniku lub awarii pozostaje wpis started do ręcznej weryfikacji. Historia jest dostępna w dotychczasowym audycie WebAdmin; zawiera ID aktora, lokalny identyfikator sesji docelowej, czas i wynik (ID sesji nie jest globalne między restartami). Nie zawiera haseł, CID, nicków ani powodów. Hub bez bazy zachowuje kick w pamięci, bez historii. Aktualizacja wymaga kopii zapasowej, migracji 12 i grantów instalatora. Starszy binarny hub nie obsługuje schematu 12; downgrade wymaga zgodnej kopii sprzed aktualizacji.

## Weryfikacja

Dodano testy modelu CIDR, aliasów IPv4, nakładania i wygaśnięcia, testy reaktora dla konta/CID/IP, zamykania i ponownego wejścia po cofnięciu, test procesu z MariaDB dla nowego/cofniętego bana bez restartu oraz testy parsera WebAdmin. Wymagane pozytywne CI dla dokładnego commitu; nie jest to zgoda na produkcję.

Przed downgrade cofnij aktywne bany CIDR albo przywróć zgodną zweryfikowaną kopię bazy. Starszy kod odrzuca nieobsługiwane aktywne wpisy CIDR przy starcie.
