# Etap IV — weryfikacja adresu e-mail i rejestracja kont

**Stan na 27 listopada 2026: IMPLEMENTACJA GOTOWA / OWNER ZGŁOSIŁ UDANE LOGOWANIE / ODBIÓR KOŃCOWY OTWARTY.**

Według [Issue #10](https://github.com/adrianf87/dc24h.eu-twilight/issues/10)
OWNER pomyślnie zalogował się na publiczny WebAdmin
`https://server-747585786.dc24h.eu:7278` jako `Owner` hasłem
i ośmiocyfrowym kodem doręczonym na `admin@dc24h.eu`.
Potwierdził także dashboard, stan usługi kont i zmianę hasła.
To dowód operatora, **nie** niezależna kwalifikacja bezpieczeństwa,
akceptacja `OWNER STAGE IV ACCEPTANCE` ani zgoda na scalenie.
Zgłoszenie Issue #10 pozostaje otwarte. Implementacja pozostaje w [Draft PR #27](https://github.com/adrianf87/dc24h.eu-twilight/pull/27).

## Aktualny model kont i kodów

- Chroniony `dc24h-stage4-init` czyta plik
  `/etc/dc24h/stage4-webadmin-bootstrap.env` należący do root (0600),
  przygotowuje zarezerwowane konto `Owner`, natywny weryfikator hasła C++
  oraz tabele Stage IV MariaDB. Produkcyjna i jednorazowa testowa baza są odrębne. Nigdy nie commituj haseł, sekretów SMTP lub bazy ani nie kopiuj rekordów produkcyjnych do CI.
- Pierwsze logowanie Administratora wymaga hasła i kodu na jego skonfigurowany
  adres e-mail; poprawny kod weryfikuje skrzynkę i aktywuje konto.
  Każde następne logowanie Administratora i innych użytkowników wymaga ponownego podania hasła i nowego kodu.
- Publiczne **Załóż konto** pozwala utworzyć tylko użytkownika `registered`:
  użytkownik wprowadza nazwę, hasło i e-mail, potwierdza skrzynkę kodem,
  a następnie loguje się osobno. Adres przesłany podczas rejestracji nie jest zaufanym odbiorcą kodów logowania przed weryfikacją. Nie może sam nadać sobie praw admin/OWNER.
- Formularz logowania **nie wybiera odbiorcy**. Zweryfikowany e-mail pochodzi
  z prywatnego rekordu konta; pole `EM` publicznego profilu ADC nie stanowi
  dowodu tożsamości. Uprawnienia, status i wersja poświadczeń są ponownie
  sprawdzane w backendzie C++.
- Kod ma osiem cyfr, nie jest przechowywany jawnie (HMAC), wygasa po pięciu
  minutach, jest jednorazowy i dopuszcza maksymalnie pięć błędnych prób.
  Błędna dostawa, replay kodu, zawieszenie konta, zmiana roli, unieważnienie i wygaśnięcie sesji
  muszą działać fail-closed. Samo hasło albo sam kod nie wystarczają.
- Publiczne logowanie Stage IV używa **hasła + e-mail OTP**, nie passkey. Historyczny lokalny pilotaż passkey jest odrębny i nie daje dostępu do Stage IV. Zmiany e-mail,
  odzyskiwanie kont oraz nadawanie ról uprzywilejowanych wymagają osobnej,
  audytowanej, zatwierdzonej przez OWNER procedury offline poza formularzem rejestracyjnym.

## SMTP i podział usług

- Apache kończy TLS na TCP 7278, egzekwując dokładny Host/Origin oraz allowlist ścieżek i metod; Node działa wyłącznie pod
  `127.0.0.1:4278` jako `dc24h-webadmin` i łączy się z prywatnym C++
  przez ograniczony Unix bridge z kontrolą UID. ADCS pozostaje na 1512.
- Nadawcą jest `admin@dc24h.eu`, transport zapewnia `/usr/bin/msmtp`
  z weryfikacją TLS. Sekrety należą do konta usługi w prywatnym pliku
  `/var/lib/dc24h-stage4/.msmtprc` (0600), nigdy w repo, logach lub CI.
  OWNER potwierdził połączenie home.pl na porcie 465 z TLS implicit
  (`tls_starttls off`); dla portu 587 typowo używa się STARTTLS. Zweryfikuj rzeczywistą konfigurację dostawcy, certyfikat i odbiór wiadomości bez ujawniania poświadczeń lub kodów.
- Ciasteczka `Secure`, `HttpOnly`, `SameSite=Strict` nie są izolowane
  numerem portu. Konieczny pozostaje niezależny test ich przekazywania
  między portami usług tego samego hosta, akceptacji i logowania sesji, nagłówków proxy, CSRF oraz wszystkich zabronionych tras.

## Obecna procedura i ograniczenia

Do bootstrapu, instalacji pakietu, uruchomienia usług, kontroli SMTP, backupu, restore i rollbacku stosuj
[aktualną instrukcję wydzielonej usługi Debian 13](STAGE_IV_DEDICATED_SERVICE.md).
**Nie używaj starej procedury**
`public-email-enroll-main.mjs --catalog verified-emails.json`:
aktualny Stage IV utrwala weryfikację związaną z konkretnym kontem w MariaDB, a pierwsze
potwierdzenie Administratora następuje przez formularz WebAdmin.

Przed kolejną zmianą VPS zidentyfikuj przejrzany SHA i tożsamość zainstalowanych binariów oraz konfiguracji i oddzielną
zgodę OWNER. Udane logowanie nie oznacza zgody na restart, firewall,
migrację prywatnych danych, wydanie wersji ani scalenie PR.

## Nadal wymagane do odbioru

1. Niezależne zewnętrzne testy HTTPS/TLS/SAN/SNI/Host/Origin i odrzuceń
   niedozwolonych metod, nagłówków i tras; brak publicznego dostępu
   do MariaDB, wewnętrznego API, portu Node 4278 i panelu developerskiego.
2. Rzeczywiste negatywne testy autoryzacji: wygasłe/powtórzone OTP, niedozwolone i cofnięte role, błędne konto/sesja, CSRF, limity oraz nakładanie się cookies na
   innych portach HTTPS tej samej domeny.
3. Weryfikacja nowego użytkownika przez rzeczywistą skrzynkę, odzyskanie po utracie skrzynki, unieważnienie sesji i audytowalne zmiany ról/poświadczeń, bez ujawniania sekretów w raportach.
4. Udokumentowane dowody niedestrukcyjnego recovery, backup/restore i rollbacku na zatwierdzonym celu
   bez celowego restartowania działającego huba Stage III/VPS na potrzeby testu.
5. Formalny zapis decyzji o publicznej aktywacji,
   `OWNER STAGE IV ACCEPTANCE` i późniejsze osobne `OWNER MERGE GO`; bez automatycznego merge.

Ostatni zatwierdzony kod przechodził CI na GitHub-hosted Ubuntu
22.04, 24.04 i 26.04. Zmiany dokumentacji tworzą nowszy SHA,
dlatego należy zweryfikować osobne statusy dla konkretnego commita. Celowo wyłączonych z zakresu zewnętrznych testów Etapu III nie liczyć jako wykonanych.
