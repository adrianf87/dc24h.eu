# Bany na żywo — kandydat RC.1 Build 22

Rozszerzenie istniejącej usługi banów MariaDB, bez zmiany migracji SQL i grantów bazy. Zapisy API zachowują dotychczasowe uwierzytelnianie, dowód hasła i hierarchię.

- Typ `ip` obsługuje dokładny IPv4/IPv6 oraz CIDR, np. `192.0.2.0/24`, `2001:db8::/32`. Bity hosta są zerowane, /32 i /128 normalizowane do pojedynczego adresu. Klient IPv4 zapisany jako mapped IPv6 podlega regułom IPv4; mapped IPv6 w zapisie CIDR jest odrzucany. /0 obejmuje całą rodzinę adresów, również personel i współdzielony NAT. Limit 4096 aktywnych reguł pozostaje. Blokada stała ma pierwszeństwo, inaczej wygrywa najpóźniejsze wygaśnięcie.
- Przy włączonej bazie oddzielny wątek SQL tylko do odczytu pobiera kompletną spójną migawkę, standardowo co dwie sekundy plus opóźnienie SQL i reaktora. Wyłącznie reaktor wymienia niezmienną politykę i zamyka pasujące sesje aktywne lub oczekujące. Nowe połączenia są blokowane. Cofnięcie wpisu działa przez tę samą ścieżkę; klient musi połączyć się ponownie.
- Awaria odświeżania pozostawia ostatni poprawny katalog i zapisuje stałe ostrzeżenie w logu. Nowy ban może nie zostać zastosowany do czasu odzyskania SQL. Nie ponawiamy zapisów.
- Przy włączonej bazie `GET /api/v1/status` zawiera agregat `ban_refresh`: enabled, degraded, reads, failures, applied, sessions_closed, last_success_at (UTC Unix, 0 przed pierwszym poprawnym odczytem w tle). Liczniki są ciągami dziesiętnymi i zerują się przy restarcie. To stan odświeżania, nie potwierdzenie konkretnego bana.
- Dotychczasowe API serwisowe i Stage IV nadal zwracają `restart_required: true`, ponieważ osobna usługa kont nie potwierdza wczytania konkretnego zapisu i może współpracować ze starszym hubem. W sprawnym Build 22 samo odświeżanie nie wymaga restartu. Jeśli egzekwowania nie można potwierdzić, pozostaje procedura serwisowa i restart.
- `+kick` nadal działa na żywo. Dodano prywatny `POST /api/v1/stage4/kick`, dostępny przez uwierzytelniony WebAdmin. Wymaga sesji Owner/Administrator, aktualnego hasła, potwierdzenia KICK, identyfikatora instancji procesu i numeru sesji docelowej. Reaktor ponownie sprawdza hierarchię i nie pozwala wyrzucić własnego konta ani równorzędnej/wyższej roli. Żądanie oczekuje w pojedynczym ograniczonym slocie, bez SQL w reaktorze. Instalator dodaje hubowi wyłącznie SELECT dla `dc24h_account_credentials`, `dc24h_emails`, `dc24h_sessions`; starsza instalacja wymaga aktualizacji uprawnień. Komendy ADC ban/unban i trwała historia kicków pozostają poza tym kandydatem.

## Weryfikacja

Dodano testy modelu CIDR, aliasów IPv4, nakładania i wygaśnięcia, testy reaktora dla konta/CID/IP, zamykania i ponownego wejścia po cofnięciu, test procesu z MariaDB dla nowego/cofniętego bana bez restartu oraz testy parsera WebAdmin. Wymagane pozytywne CI dla dokładnego commitu; nie jest to zgoda na produkcję.

Przed downgrade cofnij aktywne bany CIDR albo przywróć zgodną zweryfikowaną kopię bazy. Starszy kod odrzuca nieobsługiwane aktywne wpisy CIDR przy starcie.
