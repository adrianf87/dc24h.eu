# Odzyskiwanie WebAdmina Stage IV

[Wróć do przewodnika](STAGE_IV_DEDICATED_SERVICE.md)

## Kopia, odzyskiwanie i wycofanie

W zaszyfrowanej kopii przechowuj bazę wraz z procedurami, prywatne pliki
runtime etapu IV i odpowiadające im pliki wersji, Apache i systemd. Zapisz
port, zgodny plik aktywacji, stan włączenia witryny oraz dodatki do jednostek.

```sh
umask 077
backup="/root/stage4-production-$(date -u +%Y%m%dT%H%M%SZ).sql"
mariadb-dump --protocol=socket --single-transaction --routines \
  --databases dc24h_stage4_production >"$backup"
```

Przećwicz odtworzenie na osobnym serwerze MariaDB. Operator przywracania
potwierdza tożsamość i zgłoszenie niezależnym kanałem, a decyzję zapisuje
w chronionym dzienniku. Po utracie skrzynki konto pozostaje zawieszone
do odzyskania skrzynki lub przeprowadzenia audytowanego przekazania własności
przez narzędzie C++. Nie oznaczaj e-maila jako zweryfikowanego ręczną zmianą
bazy. Po odtworzeniu zgodnej kopii i sprawdzeniu migracji, przed otwarciem
dostępu, usuń wpisy z `dc24h_sessions` i `dc24h_challenges`. To wyczyści
również oczekujące rejestracje.

Wycofanie etapu IV:

```sh
a2dissite dc24h-stage4-webadmin
apache2ctl configtest && systemctl reload apache2
systemctl disable --now dc24h-stage4-webadmin.service
systemctl stop dc24h-stage4-bridge.service dc24h-stage4-auth.service
systemctl is-active dc24h-stage3-adcs.service
```

Przy wycofaniu z kopii odtwórz poprzedni zgodny zestaw binariów Stage IV,
witryny Apache, pliku aktywacji i jednostek. Sprawdź porty `Listen` i
`VirtualHost`, reguły Host i Origin oraz zgodny Origin w Node. Uruchom
`apache2ctl configtest` przed przywróceniem zapisanego stanu włączenia.
Sprawdź HTTPS, logowanie hasłem i OTP, role, wylogowanie i ADCS. Odtwarzaj
bazę tylko w razie potrzeby na podstawie odrębnej decyzji uwzględniającej
nowsze rejestracje. Zachowaj działający hub ADCS i certyfikat Let's Encrypt.

## Odbiór

Workflow testowy uruchamia `stage4_test_install` na jednorazowym
runnerze, żeby sprawdzić zachowanie witryny, ponowną instalację, awarię i
wycofanie. Test `stage4_test_database 7178` z osobną bazą sprawdza inicjalizację konta, migracje,
C++ i MariaDB, transakcje, rejestrację, kody, symulowane awarie SMTP, restart
bazy oraz kopię i odtwarzanie w środowisku jednorazowym. CI obejmuje
GitHub-hosted Ubuntu 22.04, 24.04 i 26.04 dla dokładnego SHA badanego kodu.
Aktywacja produkcyjna wymaga odrębnej decyzji właściciela.
OWNER zgłosił 27 listopada 2026 udane logowanie Administratora kodem e-mail
i zmianę hasła. Oddzielnie udokumentuj SHA rzeczywiście wdrożonego kodu,
stan usług, doręczenie poczty oraz niezależne testy TLS, odmów dostępu,
uprawnień, sesji, odtworzenia i rollbacku. Po zmianach dokumentacji powstaje
nowy SHA wymagający osobnej weryfikacji CI. Zielone CI i potwierdzenie
operatora nie są `OWNER STAGE IV ACCEPTANCE` ani `OWNER MERGE GO`.


Sesja publicznego WebAdmin wygasa domyślnie po 30 minutach bezczynności. Owner i Administrator mogą zmienić limit w **Moje konto i sesje**. Aktywność w przeglądarce odnawia sesję, a brama WebAdmin i API C++ sprawdzają termin zapisany w MariaDB. Po zalogowaniu hasłem i kodem e-mail uprawnione operacje korzystają z aktywnej sesji.
