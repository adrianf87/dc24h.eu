# Audyt aktualizacji serwera i bazy — RC.1 Build 5

Historyczny audyt przed implementacją. Aktualny eksperymentalny mechanizm opisuje [Aktualizacja offline](SERVER_UPGRADE.md); NO-GO do czasu kwalifikacji pozostaje.

**Stan: projekt aktualizacji / NO-GO dla automatycznej aktualizacji produkcyjnej.**
Przegląd statyczny źródeł na commicie [e988d92](https://github.com/adrianf87/dc24h.eu/commit/e988d9281a4e1faadef63dc75224c277594f56d6), 2026-12-01. Nie wykonano instalacji ani testów na rzeczywistym MariaDB/systemd; nie weryfikowano wyników CI. Ten dokument nie włącza nowego trybu aktualizacji.

## Co działa obecnie

| Obszar | Stan źródeł |
| --- | --- |
| Wersja wydania | `release_metadata()` w [instalatorze](../../src/operations/installer/release.cpp) buduje etykietę z DC24H_RELEASE_NAME: **dc24h.eu RC.1 Build 5**. Hub i WebAdmin mają wersję 0.9.20-rc.1+build.5. |
| Wersja schematu | [0006_installation_inventory.sql](../../database/stage4/0006_installation_inventory.sql) definiuje dc24h_schema_versions; syncSchemaVersion() w [stage4-inventory.ts](../../webadmin/server/stage4-inventory.ts) zapisuje etykietę, wersje komponentów, oba numery migracji oraz poprzednią etykietę. Wartość wersji aplikacji nie zastępuje technicznego numeru migracji. Katalog huba ma 11 migracji, Stage IV 6; faktyczne numery wynikają z rejestrów SQL. |
| Backup | backup_existing_database() wykonuje mariadb-dump z routines/events/triggers i single-transaction; plik 0600 pod /var/backups/dc24h/ otrzymuje SHA-256. Brak próbnego odtworzenia oraz pełnej skoordynowanej kopii plików i prywatnego stanu w tej ścieżce. |
| Reset | prepare_existing_database() pomija bazę tego samego identyfikatora instalacji albo pustą. Przy obcej niepustej bazie wymaga potwierdzenia lub MARIADB_RESET_EXISTING=true; potem tworzy dump, opcjonalnie eksportuje użytkowników bez roli owner bezpośrednio z działającej bazy i usuwa jej obiekty. To reinstalacja, nie pełna aktualizacja. |
| Import | [stage4-db-migration.ts](../../webadmin/server/stage4-db-migration.ts) importuje wybrane konta, weryfikatory, e-maile, nick/CID i bany. Eksport jest oddzielny od dumpu SQL, import nie czyta dumpu. Konta Owner, poświadczenia ADC, pozostałe tabele (np. audyt, historia wersji i instalacji) nie są odtwarzane tą ścieżką. Konto jest pomijane tylko wtedy, gdy dokładnie te same bajty nazwy już istnieją. Inne konflikty mogą być pomijane, a identyfikatory kont i autorów banów mapowane. |
| Inwentarz | dc24h_installed_releases i dc24h_installed_files zapisują wydanie, SHA Git, ścieżkę źródłową/docelową, komponent, rozmiar, właściciela, grupę, tryb, SHA-256 pliku niesekretnego i flagę sekretu. To częściowy katalog, nie kompletny manifest instalatora. |
| Pliki | `stage4_install.py` nadpisuje wskazane binaria, SQL, JS, jednostki i inne artefakty; npm ci zarządza własnym drzewem zależności. Manifest rejestruje tylko .package-lock.json z node_modules, nie wszystkie jego pliki. Opcjonalny plik poświadczeń powstaje po record_inventory(); brak też pełnego rejestru zmian AppArmor i plików zarządzanych przez pakiety systemowe. Nie ma porównania manifestów w celu usuwania starych plików. |

## Najważniejsze ryzyka

- --reset-install usuwa prywatną konfigurację, stan huba/WebAdmin i rekord instalacji. W obecnym przebiegu wywołanie installation_record() (z ewentualnym resetem) oraz instalowanie nowych plików następują przed backup_existing_database(). Nie jest to bezpieczna kolejność aktualizacji.
- Wyczyszczenie bazy usuwa również tabele historii, inwentarza i migracji. Import użytkowników nie zachowuje ich; nowy wpis może być oznaczony jako install zamiast upgrade.
- record_inventory() pomija brakujące ścieżki i duplikaty; nie można na tej podstawie bezpiecznie uznać wszystkich plików za kompletne. recordInstallationInventory() ponownie wykorzystuje bieżący rekord przy zgodnych etykietach i numerach migracji, nawet jeżeli git_commit się zmienił; nadpisuje jego listę plików. Nie daje to niezmiennej historii każdego builda.
- SQL DDL (DROP/CREATE) nie jest jedną odwracalną transakcją. Sam sukces mariadb-dump nie gwarantuje możliwości odtworzenia. Nie wolno usuwać produkcyjnych danych ani plików przed sprawdzeniem kopii.
- Nie usuwać na podstawie dowolnych ścieżek pobranych z SQL. Obecny walidator inwentarza nie jest polityką do kasowania plików root. Zachować sekrety, certyfikaty, prywatny stan, dane operatora i pliki pakietów systemowych.

## Docelowy tryb aktualizacji (do implementacji)

Jawny tryb upgrade, odrębny od resetu i świeżej instalacji. Zachować identyfikator instalacji, konta Owner, hasła i zgodne klucze ADC oraz WebAdmin. Nie ustawiać resetu domyślnie. Zmiany wersji wyprowadzać z metadanych źródeł (nie hardkodować Build 5 dla przyszłych buildów). Zachować [procedurę wycofania](REBRAND_MIGRATION.md).

1. Odczytać bieżące wydanie, SHA, oba rejestry migracji i stary manifest. Wymagać kompletności lub jawnej migracji inwentarza starszej instalacji; sprawdzić zgodność i ścieżki. Zablokować równoległe aktualizacje. Plan bez zmian danych jako domyślny krok.
2. Zbudować nowy kod w katalogu staging bez nadpisywania aktywnych plików. Sprawdzić docelowy manifest i dostępne miejsce.
3. Po zgodzie operatora zatrzymać wszystkich zapisujących (hub, WebAdmin, bridge, auth i zewnętrznych klientów SQL); zachować stan usług. Wykonać dopasowaną kopię pełnego SQL i plików, kluczy, konfiguracji i inwentarza. Zabezpieczyć pliki 0600/0700, sprawdzić rozmiary i hasze oraz utrwalić zapis na dysku.
4. Odtworzyć kopię w odizolowanej bazie lub instancji MariaDB z osobnymi poświadczeniami i zablokowanym ruchem produkcyjnym. Utworzyć czysty schemat docelowy z katalogu nowego kodu. Przenieść dane z odtworzonej kopii poprzez jawnie wersjonowane transformacje, zachowując klucze, relacje, dane kont, ADC, audyt, historię instalacji i wersji. Nie wgrywać starego DDL do docelowego schematu. Nie pomijać nieznanych danych po cichu. Kontrolować liczbę rekordów, referencje, integralność, uprawnienia, dane bezpieczeństwa i migracje.
5. Przygotować nowy manifest wszystkich plików zarządzanych przez instalator: względna ścieżka w dozwolonym katalogu, typ, komponent, wersja, metadane, hash dla niesekretów i polityka zarządzania (kod wymienialny, stan chroniony, plik pakietu). Uwzględnić runtime i npm lub opisać je jako całe wymienialne drzewa z osobnym kompletnym manifestem. Prywatne dane i certyfikaty nie należą do zbioru usuwalnego.
6. Wyliczyć dodane, zmienione, bez zmian i wycofane pliki. Usuwać wyłącznie wcześniej zarządzany kod, którego nie ma w nowym manifeście, po weryfikacji typu, właściciela, sumy oraz położenia bez symlinków i po wykonaniu kopii. Pliki nieznane, zmienione przez administratora albo chronione pozostawić i zgłosić. Nie usuwać rekurencyjnie katalogów współdzielonych.
7. Dopiero po kwalifikacji czystej bazy i nowych plików dokonać kontrolowanego przełączenia w oknie serwisowym. Jeśli wymagana jest ta sama nazwa bazy, wyczyścić docelową bazę dopiero po zweryfikowaniu odtworzenia; zachować możliwość powrotu do dopasowanej kopii. Po kontroli migracji, logowania, uprawnień, integralności danych i plików zapisać atomowo nową historię jako upgrade oraz is_current=TRUE; poprzednie rekordy zachować. To nie jest zgoda na automatyczną aktywację.
8. W razie błędu nie kontynuować na częściowo odtworzonej bazie. Przywrócić razem poprzednią wersję SQL, kodu i prywatnego stanu, zweryfikować oraz dopiero po zgodzie wznowić usługi.

## Kontrola wersji po instalacji (tylko odczyt)

Poniższe zapytania wykonać jako uprawniony operator w wybranej bazie MariaDB, nie na bazie systemowej. Oczekiwany pojedynczy rekord bieżący i zgodne etykiety, jeżeli zainstalowano Build 5 i wszystkie kroki zakończyły się sukcesem.

```sql
SELECT schema_version, hub_version, webadmin_version,
       native_migration_version, webadmin_migration_version,
       previous_schema_version
FROM dc24h_schema_versions WHERE is_current = TRUE;

SELECT id, release_name, db_schema_version, git_commit, action
FROM dc24h_installed_releases WHERE is_current = TRUE;

SELECT f.component, f.installed_path, f.file_size, f.file_mode, f.is_secret
FROM dc24h_installed_files f
JOIN dc24h_installed_releases r ON r.id = f.release_id
WHERE r.is_current = TRUE ORDER BY f.installed_path;
```

## Warunki odbioru implementacji

- Świeży Build 5 zapisuje oczekiwaną etykietę; kolejny build zapisuje nową wersję i zachowuje poprzednią historię, także gdy zmienił się tylko SHA Git.
- Aktualizacja rzeczywistej izolowanej bazy MariaDB z danymi wszystkich klas, w tym Owner, aktywnymi i odwołanymi poświadczeniami, banami, audytem oraz poprzednim inwentarzem: porównanie danych i relacji przed/po. Nieoczekiwany konflikt lub utrata rekordu to FAIL.
- Awaria backupu/odtworzenia, błędna suma, brak miejsca, niekompletny manifest, przerwanie DDL, instalacji lub przełączenia: brak czyszczenia przed kwalifikacją, odwracalny stan po awarii.
- Aktualizacja plików A/B: nowy kod zastępuje stary, tylko zatwierdzone nieużywane pliki są usuwane, sekrety i lokalne zmiany zostają; testy z symlinkiem i ścieżką poza katalogiem muszą odmówić usunięcia.
- Zweryfikowany rollback dopasowanego SQL i prywatnego stanu oraz kodu; rzeczywiste testy ADC/ADCS i WebAdmin. Istniejące testy [instalatora](../../tests/install_dc24h_config_tests.cpp) i [inwentarza](../../webadmin/tests/stage4-inventory.test.ts) są punktem wyjścia, nie dowodem pełnej aktualizacji.

Do wykonania pozostaje implementacja oraz kwalifikacja na izolowanym systemie; ten audyt nie wykonuje resetu, migracji, aktualizacji ani wdrożenia.
