# Beta 0.4.15 — odtwarzanie po awarii w Etapie IV

Instrukcja **próby na odizolowanej instalacji**, nie potwierdzenie poprawnego odzyskania danych produkcyjnych. Nie wykonywano awarii ani przywrócenia bazy na docelowym Debianie 13. RPO, RTO i spójność bazy: **NOT MEASURED**.

## Przygotowanie spójnej kopii

1. Uzyskaj zgodę na utrzymanie, zatwierdzone okno niedostępności i obecność drugiego, niezależnego operatora. Przygotuj osobne konta, testową instancję MariaDB, Apache2, lokalny hub i bramę. Zapisz początkowy SHA, schemat konfiguracji i bazy **v11**, wersje binarium C++, WebAdmin, MariaDB i Apache2 oraz czas preflight.
2. Rozłącz aktywne połączenia klientów, zatrzymaj lokalną bramę, przerwij zapisy huba do bazy i upewnij się, że procesy rzeczywiście nie zapisują plików. Opcja `--ack-stopped` to potwierdzenie operatora, nie automatyczny detektor uruchomionych usług. Nigdy nie kopiuj działającego dziennika anty-replay, kluczy lub limitera z niezakończonym zapisem.
3. Zrób spójny `mariadb-dump` przez prywatne gniazdo Unix, z konfiguracją uwierzytelniania `0600`, spójnością transakcyjną i przejrzanymi opcjami; sprawdź kod wyjścia, plik, sumy, liczbę tabel i czas dumpa. Nie przywracaj dumpa zawierającego `CREATE DATABASE`/`DROP DATABASE` do działającego serwera produkcyjnego. Użyj **nowej, osobnej instancji**.
4. Zachowaj jako jeden zestaw pięć prywatnych plików bramy: TOTP, replay, audit, passkeys i rate limits. Szyfrowane archiwum poza hostem, ograniczenie dostępu i retencja są obowiązkami operatora. Narzędzie nie wysyła danych do sieci.

Przykłady na **zatrzymanej instalacji testowej**; katalogi nadrzędne prywatne `0700`, pliki `0600`, bez dowiązań symbolicznych:

```sh
./build/stage4_private_recovery_drill snapshot --source /var/lib/dc24h-remote --destination /var/lib/dc24h-rehearsals/snapshot-001 --ack-stopped --ack-isolated
./build/stage4_private_recovery_drill verify --source /var/lib/dc24h-rehearsals/snapshot-001 --ack-isolated
./build/stage4_private_recovery_drill restore --source /var/lib/dc24h-rehearsals/snapshot-001 --destination /var/lib/dc24h-rehearsals/restored-001 --ack-stopped --ack-isolated
```

`restore` zapisuje wyłącznie do **nowego, oddzielnego** katalogu; katalogi docelowe nie mogą istnieć wcześniej; katalog docelowy nie może leżeć wewnątrz źródła ani kopii zapasowej. Narzędzie nie zastępuje danych aktywnych usług i niczego nie uruchamia. Manifest zawiera tylko rozmiary, hashe i kanoniczny czas UTC. Po preflight narzędzie ponownie sprawdza wszystkie hashe źródła i odrzuca zmiany po weryfikacji manifestu; sprawdza SHA-256 przy kopiowaniu, porównuje pięć odtworzonych plików z oryginalnym manifestem, kontroluje rozmiary, formaty MFA/passkey/replay/limiter, kanoniczny czas UTC w manifeście i łańcuch haszy audytu. Poprawny format czasu nie dowodzi jego autentyczności. Narzędzie odrzuca kopie zmodyfikowane, ucięte, niespójne i dowiązania. **Po błędzie może pozostać niekompletny katalog docelowy; nie wolno go instalować.** Odtworzony katalog zawiera tylko pięć plików usług, bez manifestu. Manifest ani pliki prywatne nie mogą trafić do artefaktów GitHub CI.

## Scenariusze obowiązkowe

1. **Niedostępność MariaDB:** obserwuj odmowy operacji, czas awarii i poprawność uprawnień po przywróceniu usługi. Zapisz czas pierwszej odmowy, negatywne kontrole, restart i walidację read-only. Brama nie może używać cache autorytetu, gdy API C++ utraci grant z bazy. Nie wstrzykuj awarii do produkcyjnej DB.
2. **Restart huba, Apache2 i bramy:** sprawdź nasłuch wyłącznie lokalny, stałe trasy read-only, poprawną nazwę i łańcuch TLS, sesje/CSRF unieważnione po restarcie bramy oraz wymaganie świeżego hasła i TOTP/passkey.
3. **Uszkodzony audit/replay/passkeys:** system musi odmówić dostępu (fail closed). Zabezpiecz oryginał do analizy, nie kasuj historii, nie nadpisuj jej pustym plikiem. Odtwarzaj wyłącznie zgodny zestaw pięciu plików z jednej zweryfikowanej migawki, po zatwierdzeniu i odrębnej kontroli grantów C++. Nie syntetyzuj nowego łańcucha audytu dla uruchomienia.
4. **Próba odtworzenia:** importuj MariaDB do nowej jednorazowej instancji o innej tożsamości bazy/usługi i sprawdź schemat migracji v11, liczbę rekordów, poświadczenia bez wypisywania sekretów oraz integralność prywatnego zestawu natywnymi parserami C++/Node przed obsługą żądań. Wykonaj negatywne testy odtwarzania sesji i replay, bez ujawniania danych kont, następnie zniszcz wyłącznie jednorazową instancję próbną.
5. **Rollback:** zatrzymaj instalację testową, przywróć poprzednio przypiętą binarkę/konfigurację oraz odpowiadającą jej bazę i prywatne pliki. Etap IV **nie** wprowadza migracji SQL. Ponów kontrole startu, migracji MariaDB, WebAuthn i łańcucha audytu. Po testach ponowny dostęp jest odrębną, ręczną decyzją.

## Formularz dowodowy (uzupełnić na docelowym hoście, nie w GitHub CI)

| Dowód | Wymagana obserwacja | Stan |
| --- | --- | --- |
| Ostatnia spójna kopia / recovery point | Czas i checksum MariaDB oraz prywatnego zestawu | NOT MEASURED |
| Awaria MariaDB → odtworzenie read-only | Pierwszy błąd, czas odzyskania, kontrola grantów | NOT MEASURED |
| Restart C++/Apache2/bramy | Czasy stop/start, nasłuch i unieważnienie cookies | NOT MEASURED |
| Odmowa przy korupcji audytu i replay | Logi awarii i odrzucone żądania bez sekretów | Offline fixtures PASS; host PENDING |
| Nowa instancja DB i prywatny zestaw | Pełna integralność danych i kontrole bezpieczeństwa read-only | NOT MEASURED |
| RPO | Różnica między czasem incydentu i najnowszym zweryfikowanym spójnym punktem odtworzenia | NOT MEASURED |
| RTO | Czas od utraty usługi/incydentu do niezależnie zweryfikowanego bezpiecznego odzyskania | NOT MEASURED |

Każde odstępstwo wpisz do końcowego rejestru ryzyka.

Testy C++ sprawdzają kopię i przywracanie pięciu prywatnych plików w katalogach tymczasowych. Build 88 sprawdza ponownie wszystkie pliki źródłowe przed zatwierdzeniem migawki. Odtworzenie MariaDB, RPO i RTO wymagają prób na docelowym hoście oraz niezależnej akceptacji. [Przewodnik EN/US](../us/BETA_0.4_STAGE_IV_RECOVERY.md) · [Lista zatwierdzeń Etapu IV](BETA_0.4_STAGE_IV.md)
