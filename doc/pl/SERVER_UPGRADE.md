# Aktualizacja offline — RC.1 Build 25

**Stan: implementacja eksperymentalna, NO-GO do użycia produkcyjnego przed kwalifikacją.** Zobacz [audyt i warunki odbioru](SERVER_UPGRADE_AUDIT.md). Ten tryb jest odrębny od resetu i świeżej instalacji. Wersja pochodzi z CMake i WebAdmin; dla Build 25 jest to dc24h.eu RC.1 Build 25, a numery migracji pozostają odrębne.

## Metadane i ścieżka upgrade do Build 25

- Wersja docelowa huba i WebAdmin: `0.9.20-rc.1+build.25`; etykieta wydania i schematu: `dc24h.eu RC.1 Build 25`. Manifest kreatora WWW: `config/upgrades/0.9.20-rc.1+build.25.json`, wersje źródłowe Build 20, 21, 22, 23, 24 oraz 25. Warunkiem jest zgodny inwentarz instalacji i historia migracji.
- Katalogi SQL pozostają niezmienione: migracje natywne 1–12, WebAdmin 1–6. Nie dopisuj pustej migracji ani nie zmieniaj sum kontrolnych wcześniej wykonanych migracji. Bootstrap zapisuje nową etykietę i historię schematu w `dc24h_schema_versions`; inwentarz rejestruje nowe wydanie, SHA Git i pliki w `dc24h_installed_releases` oraz `dc24h_installed_files`.
- W kreatorze WWW wybierz tę samą bazę albo kopię do pustej bazy, aby zachować dane. Zachowaj wszystkie konta, role, hasła, statusy, e-maile, istniejące mapowania, poświadczenia ADC, klucz ADC, konfigurację SMTP, historię i bany. Stare poświadczenia ADC1 pozostają czytelne; nowe poświadczenia ADC2 nie wymagają CID. Logowanie nie odczytuje zapisanego CID. Konta bez poświadczenia ADC nadal wymagają osobnego przygotowania hasła ADC; nie da się go odzyskać z weryfikatora scrypt. Nie scalaj automatycznie dwóch istniejących Ownerów. Tylko wariant świeżej bazy tworzy jedno nowe wspólne konto Ownera i nie przenosi starych danych.
- Kreator WWW uruchamia usługi po aktualizacji; tryb offline poniżej ich nie uruchamia. Tryb offline pozostaje ograniczony do starszego profilu z osobnymi kontami Owner i trzema zarządzanymi lokalnymi kontami SQL; nie jest ścieżką dla instalacji WWW z jednym zewnętrznym kontem SQL lub jednym wspólnym Ownerem.
- Przed użyciem wykonaj test aktualizacji Build 24 → 25 na kopii, sprawdź zachowanie klucza ADC, logowanie z poprawnym hasłem i różnymi poprawnymi parami PID/CID, odmowę błędnego hasła i niezgodnego PID/CID, WebAdmin/e-mail oraz inwentarz. Po rollbacku przywróć razem pliki, bazę i klucze z tej samej kopii sprzed aktualizacji. Build 23 nie obsługuje nowych poświadczeń ADC2; nie cofaj jedynie binariów. Zachowaj dotychczasowe kopie i certyfikaty. Manifest nie oznacza kwalifikacji produkcyjnej.

## Zakres i wymagania

- Dedykowana instalacja utworzona przez install_dc24h.py na Debian/Ubuntu, z istniejącym prywatnym installer.json, jednym bieżącym rekordem SQL i inwentarzem. Użyj tego samego pliku konfiguracji, domen, portów, kont i hasła SQL. Obie opcje resetu muszą być false. Tryb nie obsługuje zmiany hosta, nazw kont ani zdalnej bazy. Trzy dotychczasowe konta usług SQL muszą mieć wyłącznie host localhost i uprawnienia ograniczone do tej bazy. Baza MariaDB musi być dedykowana dc24h.
- MariaDB z lokalnym uwierzytelnianiem root przez socket pod /run. Na czas aktualizacji wyłącz nasłuch TCP, binlog, scheduler zdarzeń i replikację; zatrzymaj wszystkich klientów SQL, także lokalnych. Klaster Galera nie jest obsługiwany. Nie uruchamiaj usług ani innych instalatorów w trakcie.
- Przygotuj oddzielną, pustą, jednorazową instancję MariaDB tej samej wersji z innym datadir i socketem pod /run, bez TCP, binlogu i zdarzeń, dostępną wyłącznie lokalnie dla administratora. Może zawierać tylko schematy systemowe. Instalator nie tworzy ani nie uruchamia tej instancji. Dane z backupu w niej są poufne; po zakończeniu bezpiecznie usuń całą instancję testową zgodnie z polityką kopii.
- Zatwierdzony czysty checkout Git, Node.js 24 LTS, wszystkie wymagane pakiety już zainstalowane oraz miejsce na kilka kopii SQL i archiwum plików. Tryb nie instaluje pakietów apt. Zachowaj dodatkową kopię poza hostem.
- Wyłącz witrynę Apache Stage IV, przeładuj Apache, zatrzymaj hub i trzy usługi WebAdmin/bridge/auth (oraz dawne jednostki) i sprawdź stan. Drop-iny, nieznane lub zmienione pliki zarządzane blokują aktualizację. Zachowaj listę aktywnych/włączonych usług przed oknem serwisowym. Nie uruchamiaj ich automatycznie.

## Polecenia (najpierw w izolowanym środowisku testowym)

Przykładowy socket jest tylko przykładem, operator musi przygotować własną instancję:

```sh
sudo python3 scripts/install_dc24h.py --config /root/install-dc24h.conf --upgrade-plan
sudo python3 scripts/install_dc24h.py --config /root/install-dc24h.conf --upgrade-prepare \
  --upgrade-scratch-socket /run/dc24h-upgrade-test/mariadb.sock --allow-legacy-inventory
# Po zakończeniu kwalifikacji przygotuj NOWĄ pustą instancję scratch.
sudo python3 scripts/install_dc24h.py --config /root/install-dc24h.conf --upgrade \
  --upgrade-scratch-socket /run/dc24h-upgrade-test/mariadb.sock \
  --allow-legacy-inventory --confirm-upgrade
```

Plan odczytuje bieżącą wersję i ścieżki; nie czyści bazy ani nie instaluje plików (czytnik konfiguracji może ograniczyć prawa do 0600). Prepare buduje kod, zapisuje prywatną kopię SQL i plików oraz wykonuje próbę na scratch; nie zmienia produkcyjnej bazy ani plików usług. Apply odmawia ponownej destrukcyjnej instalacji już zapisanego SHA; ponawia całą kwalifikację, sprawdza czy źródło nie zmieniło się, instaluje kod i dopiero potem przebudowuje bazę. Stare Build 5 rejestrowały tylko .package-lock.json z node_modules; jawne --allow-legacy-inventory dopuszcza zastąpienie całego drzewa npm po backupie. Nie używaj tej flagi do obchodzenia nowszego, kompletnego manifestu.

## Mechanizm

1. Kopia pełnego SQL (tabele, procedury, triggery i zdarzenia), plików oraz prywatnego stanu trafia do root-only /var/backups/dc24h/<baza>-upgrade-*/. Kopia uprawnień trzech kont usług również jest prywatna (grants.json). Sumy i faza są zapisane w upgrade.json. Weryfikowana jest możliwość odtworzenia SQL i zgodność archiwum plików.
2. Odtworzenie oryginału na scratch, porównanie logicznego dumpu danych, migracje nowego kodu. Następnie nowy czysty schemat z katalogów migracji, porównanie DDL, import wszystkich danych z migrowanej kopii, kontrola danych, liczników AUTO_INCREMENT i kluczy obcych. Migracja, która usuwa dotychczasową tabelę lub zmniejsza liczbę jej rekordów, wymaga jawnego przeglądu i jest odrzucana. Nieobsługiwane dodatkowe obiekty i różnice schematu powodują odmowę zamiast cichej utraty danych.
3. Kod i pliki usług są wymieniane po weryfikacji wcześniejszego hasha. Usuwane są wyłącznie wycofane, wcześniej zarejestrowane niesekretne pliki kodu z dozwolonych katalogów. Sekrety i nieznane pliki poza npm pozostają chronione; niezgodność pliku zarządzanego blokuje operację. Npm jest dedykowanym drzewem wymienialnym; nowy manifest zapisuje jego pliki i linki (hash celu linku, nie zawartości). Pakiety systemowe i zewnętrzne certyfikaty pozostają zarządzane przez operatora.
4. Po udanej próbie docelowa baza jest usuwana i odtwarzana z przygotowanego dumpu czystego schematu i pełnych danych. Weryfikacja porównuje dane przed uruchomieniem bootstrapu, który odnawia uprawnienia. Identyfikator instalacji, konta Owner, klucze, dane i historia pozostają. Nowe SHA Git nawet przy tej samej etykiecie tworzy rekord upgrade. Nie włącza usług.
5. Przy obsłużonym błędzie po rozpoczęciu wymiany próbuje przywrócić oryginalny SQL i archiwum, przenosi nieudaną instalację do prywatnej kwarantanny i odtwarza dokładnie zapisane granty trzech kont i sprawdza --database-status poprzedniego huba. Przerwanie procesu przez SIGKILL, brak zasilania lub nieudany rollback wymaga ręcznego odzyskania dopasowanej kopii; stan journal nie jest dowodem sprawności usług. Nie restartuj na częściowym stanie.

## Ograniczenia kwalifikacji

Implementacja nie została jeszcze sprawdzona na rzeczywistej parze MariaDB/systemd. Wymaga testów aktualizacji A/B, wymuszonej awarii w każdym kroku, sprawdzenia uprawnień, integralności plików oraz ADC/ADCS i WebAdmin po kontrolowanym restarcie. Nie wspiera automatycznej zmiany konfiguracji ani niestandardowego DDL; zachowanie złożonych grantów i recovery po awarii hosta wymaga osobnego testu. Wynik przygotowania offline nie jest zgodą na produkcję.
