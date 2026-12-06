# Migracja usług dc24h.eu i powrót do poprzedniej wersji

Zmianę nazwy śledzi [zgłoszenie #36](https://github.com/adrianf87/dc24h.eu/issues/36). Wdrażaj i wycofuj razem binaria huba i narzędzi oraz lokalny, zdalny i publiczny WebAdmin. Walidatory statusu w obu wersjach oczekują innych identyfikatorów serwera mimo tego samego numeru wersji programu.

## Punkt odniesienia migracji

Punktem odniesienia jest chroniona gałąź `main` na commicie `cfd979d4a9f14b158dfc2f35f270ab2d6e2a055e`. Repozytorium GitHub jest dostępne jako `adrianf87/dc24h.eu`. W istniejącej kopii użyj `git remote set-url origin https://github.com/adrianf87/dc24h.eu.git`. Historyczne tagi i raporty zachowują przypisanie do swoich rewizji i przebiegów CI.

- Nazwa w CLI, powitaniu ADC i WebAdminie to `dc24h.eu`. Instalowane programy to `dc24h`, `dc24h-owner`, `dc24h-account-admin` i `dc24h-service-controller`. Pakiet npm to `dc24h-webadmin`.
- Hub C++ udostępnia Node.js API statusu v1 przez uwierzytelnione gniazdo Unix. Lokalny i zdalny WebAdmin wymagają `server.product_id = "dc24h"` oraz `server.name = "dc24h.eu"`. Poprzedni WebAdmin wymaga nazwy Twilight. Przy mieszanych wersjach widoki statusu odrzucają odpowiedź do czasu uruchomienia zgodnych wersji.
- Apache2 obsługuje publiczne HTTPS i przekazuje żądania do lokalnej bramy Node.js. Widoki React korzystają z sesji istniejącego mechanizmu logowania. Brama Etapu IV używa MariaDB do obsługi tożsamości i sesji oraz prywatnego mostu do C++. Zachowaj zatwierdzone dla instancji DNS, TLS, WebAuthn RP ID, Origin, konta usługowe, ścieżki gniazd i dane trwałe.
- Bieżące workflow Ubuntu 22.04, 24.04 i 26.04 używają kanonicznej nazwy repozytorium. Etap V obejmuje zmiany źródłowe w PR-ach i uruchamia się po pushu do `main`. Starsze weryfikatory Beta sprawdzają pierwotne repozytoria i formaty artefaktów. [GitHub Actions CI](GITHUB_CI.md)

## Kontrola wstępna i kopia zapasowa

1. Na izolowanym Ubuntu zapisz SHA źródła, sprawdź `--version` czterech binariów i uruchom `systemd-analyze verify` dla jednostek przeznaczonych do instalacji. W oknie zmian użyj dokładnie tego samego przejrzanego builda i plików jednostek.
2. Zinwentaryzuj załadowane fragmenty jednostek, dowiązania, drop-iny i stan aktywności oraz włączenia wszystkich usług objętych zmianą. Sprawdź również nieaktywne jednostki, aliasy, generowane definicje i lokalne drop-iny pod każdą nazwą docelową. Nazwę `dc24h.service` może nadal zajmować jednostka High Starter. Uwzględnij jednostki danych instancji, np. `dc24h-stage3-adcs.service`, oraz procesy uruchamiane ręcznie, które mogą korzystać z tych samych danych lub portów.
3. Zachowaj binaria, artefakty WebAdmin, witrynę Apache wraz ze stanem jej włączenia, plik aktywacji Stage IV, definicje systemd, drop-iny, regułę Polkit i listę włączonych jednostek. Przygotuj i sprawdź zgodną kopię prywatnych konfiguracji, stanu kont i sesji oraz bazy MariaDB według procedury odzyskiwania instancji. Przechowuj kopie w magazynie dostępnym wyłącznie właścicielowi.
4. Potwierdź faktyczny host i port HTTPS, Origin, WebAuthn RP ID, konfigurację Apache i nasłuch Node wyłącznie na loopback. Wybierz `7178` dla zatwierdzonego Ubuntu lub `7278` dla historycznego Debiana. Użyj tego samego portu w argumencie instalatora i w `WEBADMIN_PUBLIC_PORT`. Zachowaj ścieżki certyfikatu, nadpisanie nagłówka IP przez Apache i prywatny most. [Instalacja i aktualizacja etapu IV](STAGE_IV_DEDICATED_SERVICE.md)

Przykład inwentaryzacji jednostek obu nazw (bez zmiany ich stanu):

```bash
units=(dc24h.service dc24h-control.service dc24h-remote-gateway.service
       dc24h-stage4-{webadmin,bridge,auth}.service)
old_units=("${units[@]/dc24h/dc24h-twilight}")
sudo systemctl show -p Id -p FragmentPath -p DropInPaths -p ActiveState \
  -p UnitFileState "${units[@]}" "${old_units[@]}"
```

## Przełączenie i weryfikacja

Po akceptacji OWNER zatrzymaj bramy i kontrolery, a potem hub i prywatne usługi. Zatrzymaj i wyłącz zainstalowane jednostki Twilight, sprawdź zakończenie każdego procesu przed wymianą plików. Usuń stare dowiązania enablement i przejrzyj aliasy/drop-iny. Dla zajętej nazwy docelowej zachowaj poprzednią jednostkę w kopii i jawnie usuń ją z aktywnej konfiguracji. Po `systemctl daemon-reload` potwierdź, że nazwa jest wolna. Zainstaluj nowe binaria, zasoby WebAdmin i pliki usług pod wolnymi nazwami. Dla wolnego celu stosuj publikację create-only, np. `sudo ln -T /etc/systemd/system/.dc24h.service.staged /etc/systemd/system/dc24h.service` po przygotowaniu przejrzanego pliku na tym samym systemie plików, z własnością root:root i trybem 0644. Istniejący cel powoduje odmowę; usuń dowiązanie staging po publikacji. Instalator Stage IV sprawdza oba zestawy jednostek i odrzuci kolizję z istniejącą jednostką.

Instalator Stage IV zachowuje istniejącą witrynę Apache zgodną z wybranym portem i przerywa pracę przy rozbieżności. Bootstrap sprawdza witrynę przed inicjalizacją i zapisuje odpowiadający jej `DC24H_STAGE4_ORIGIN`. Przed przywróceniem ruchu sprawdź `apache2ctl configtest` i wybrany Origin HTTPS.

Dla huba, kontrolera i bramy zdalnej zainstaluj przejrzaną regułę Polkit i jednostki, zanim utworzysz nowy, należący do roota plik `/etc/dc24h/dc24h-unit-migration-approved`. Zapisz poprzedni stan markera w rejestrze rollbacku. Przeładuj definicje systemd i uruchom wyłącznie zainstalowane komponenty zatwierdzone dla instancji. Uruchom hub przed włączeniem zarządzania usługami. Dla publicznego Etapu IV uruchom `dc24h-stage4-webadmin.service`, który wciąga zależności bridge i auth. `Conflicts=` zapobiega równoczesnej aktywności nazwanych par jednostek, a `After=` porządkuje start po zatrzymaniu jednostki konfliktowej. Start jednej może zatrzymać drugą, dlatego obowiązuje jawna sekwencja stop-and-verify. Marker jest dodatkową asercją startową huba. Własne jednostki i ręcznie uruchamiane procesy wymagają osobnego sprawdzenia konfliktów podczas preflight. Sprawdź połączenie ADC/ADCS i tekst powitania, zgodne status API przez prywatne gniazdo, lokalny i zdalny WebAdmin oraz publiczny WebAdmin: logowanie, OTP, role i widoki odczytu odpowiednie dla instancji. Potwierdź nieaktywność jednostek poprzednika przed przywróceniem ruchu lub enablement oraz poprawność Apache. Przy używaniu gniazda odnowienia TLS sprawdź usługę `dc24h-stage4-auth.service`.

## Wycofanie

Przykład poleceń dla jednostek odnotowanych jako zainstalowane w tej zmianie. Najpierw zatrzymaj punkty wejścia, wyłącz nowe jednostki przed zatrzymaniem usług zaplecza i potwierdź zakończenie procesów przed przywracaniem plików. Stosuj wyłącznie do komponentów danej instancji, w zatwierdzonym oknie:

   ```bash
   sudo systemctl stop dc24h-control.service dc24h-remote-gateway.service
   sudo systemctl stop dc24h-stage4-webadmin.service
   sudo systemctl stop dc24h-stage4-bridge.service dc24h-stage4-auth.service dc24h.service
   # Disable only the new units actually enabled for this instance.
   sudo systemctl disable dc24h.service dc24h-stage4-webadmin.service
   sudo rm -- /etc/dc24h/dc24h-unit-migration-approved
   ```

Zatrzymaj i wyłącz nowe usługi przed przywróceniem starej wersji. Usuń wyłącznie pliki jednostek zainstalowane podczas tej zmiany i znacznik migracji. Przywróć binaria, WebAdmin, jednostki, drop-iny, Polkit i poprzedni stan znacznika z kopii. Jeżeli zmieniono witrynę Apache, przywróć ją razem ze stanem włączenia i zgodnym plikiem aktywacji Stage IV. Sprawdź poprzedni Origin i `apache2ctl configtest` przed przywróceniem ruchu. Jeśli wcześniejsza instalacja miała pierwotny marker Twilight, odtwórz jego zapisany stan. Prywatne dane przywracaj wyłącznie według istniejącej procedury odzyskiwania, gdy jest to wymagane. Uruchom `sudo systemctl daemon-reload` i uruchom poprzedni hub, zweryfikuj go z odpowiadającym mu buildem WebAdmin przed ponownym włączeniem zapisanych poprzednich usług. Przywróć także publiczne jednostki Stage IV i kontrolery właściwe dla tego hosta. Dla Twilight uruchom hub przez `sudo systemctl start dc24h-twilight.service` i sprawdź go z odpowiadającą mu wersją WebAdmin.

[Angielska procedura z poleceniami](../us/REBRAND_MIGRATION.md)
