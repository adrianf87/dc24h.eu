# Wdrożenie publiczne, etap II — instalacja i odzyskiwanie Debian 13 (P0)

**Śledzenie:** [Issue #10](https://github.com/adrianf87/dc24h.eu-twilight/issues/10), etap II.
**Status historyczny:** zaproponowano kwalifikację na jednorazowym hoście zatwierdzonym przez OWNER; odbiór etapu II oczekuje.
**Granica:** instalacja jako root i jednostki systemd należące do testu są dozwolone na dedykowanym VPS testowym; bez migracji istniejących usług/danych, zmian DNS/zapory, publicznego huba lub WebAdmina, wydania ani produkcyjnego GO.

Dawny samodzielny runner Debian 13, jego katalog konfiguracji, uprzywilejowany workflow, dowód instalacji root i testy runnera zostały usunięte. CI korzysta wyłącznie z GitHub-hosted Ubuntu 22.04/24.04/26.04. Publiczny VPS Debian nie jest dostępny dla Actions. Uprawnienia `sudo` runnera dotyczą tylko tymczasowej VM Ubuntu i nie dowodzą instalacji, odtworzenia kopii ani rollbacku na Debianie 13.

Raporty historyczne dokumentują wcześniejszą kwalifikację, a nie aktualną ścieżkę automatyzacji. Nowe testy systemu Debian 13 wymagają osobnego dostępu OWNER do izolowanej jednorazowej maszyny. Oryginalne jednostki huba, odtwarzanie prywatnej MariaDB, rollback wersji historycznych, utrata zasilania oraz produkcyjne RPO/RTO pozostają poza zakresem Ubuntu CI.

Dowody izolowanych testów Debian 13/ncdc i odbiór etapu I przez OWNER zawiera [raport odbioru](https://github.com/adrianf87/dc24h.eu/blob/cca619f3830e2ba723eb2ed37d7c5a3989b72fa0/logs/tests/DEBIAN13-STAGE-I-FINAL-ACCEPTANCE.md). Etap II to osobna kwalifikacja instalacji i odzyskiwania systemu; zielone CI i nieaktywny pakiet .deb nie certyfikują istniejącego hosta Debian.

## 1. Bezpieczna inwentaryzacja hosta

`dc24h-public-stage2-preflight` działa wyłącznie do odczytu i wypisuje ograniczony JSON na stdout. Uruchamiać jedynie na hoście zatwierdzonym przez OWNER, z przypiętym i przejrzanym SHA. Pełna widoczność procesów i metadanych wymaga root; bez niego inwentaryzacja kończy się odmową.

```sh
stage2_sha="<exact-40-character-review-sha>"
test "$(git rev-parse HEAD)" = "$stage2_sha" || exit 2
cmake -S . -B build -DBUILD_TESTING=OFF
cmake --build build --target dc24h-public-stage2-preflight
sudo ./build/dc24h-public-stage2-preflight --source-dir . --expected-sha "$stage2_sha"
```


Skrypt nie zapisuje plików, nie instaluje pakietów, nie uruchamia ani nie zatrzymuje usług, nie odpytuje prywatnych baz, nie odczytuje sekretów, nie tworzy markerów zgody i nie zmienia nasłuchów. Zbiera:

- SHA źródła, identyfikację Debian 13, jądro, architekturę, liczbę CPU, PID 1 i dostępność menedżera systemd.
- Obecność narzędzi, bez pełnego inwentarza pakietów ani zmiennych środowiska.
- Stan aktywacji `dc24h.service` i `dc24h-twilight.service`, liczbę procesów według stałych nazw binariów oraz stan markera OWNER, nigdy jego treść.
- Typ, tryb, UID/GID stałych ścieżek instalacji legacy/nowej przez lstat; dowiązania symboliczne są oznaczane i nie są śledzone.
- Wyłącznie liczbę adresów według rodzin, bez adresów IP ani surowych interfejsów; nie ustala własności zewnętrznego adresu/NAT.
- Dokładne Conflicts jednostki, warunek markera zgody OWNER i tożsamość WebAdmin v1 `server.name`.

Kod 0 i INVENTORY_CLEAR oznacza zebranie inwentarza bez znanych blokad, nie zgodę na instalację/aktywację. Kod 2 i BLOCKED oznaczają brak warunku wstępnego lub nieznany stan usługi. Niewystarczające uprawnienia, nieczytelne metadane ścieżki/markera lub przejściowy stan jednostki także blokują wynik. Pola `production_go`, `private_state_migration_go`, `public_listener_go` zawsze mają wartość false. Przed przesłaniem zanonimizować raport; w razie potrzeby ukryć UID/GID.

Historyczny adres 51.255.80.233 może być routowany/NAT; nie wiązać z nim usługi bez niezależnej analizy topologii. Inwentaryzacja nie jest skanem portów ani dowodem dostępności z Internetu.

## 2. Powtarzalna izolowana kompilacja i instalacja etapowa (nieodebrana)

Na jednorazowej VM/klonie Debian 13, oddzielnie od działającego huba, użyć przejrzanego SHA i nowego katalogu tymczasowego:

```sh
stage2_root="$(mktemp -d -t twilight-stage2-XXXXXXXX)"
umask 022
cmake -S . -B "$stage2_root/build" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$stage2_root/prefix" \
  -DDC24H_REQUIRE_INTEGRATION_TESTS=ON
cmake --build "$stage2_root/build" --parallel 2
ctest --test-dir "$stage2_root/build" --output-on-failure
"$stage2_root/build/dc24h-twilight" --version
"$stage2_root/build/dc24h-twilight" --config config/dc24h.ini.example --check-config
cmake --install "$stage2_root/build"
sha256sum "$stage2_root/build/dc24h-twilight" \
  "$stage2_root/prefix/bin/dc24h-twilight"
```


Oba hashe muszą się zgadzać; parser statusu WebAdmin wymaga dokładnie `server.name = dc24h.eu-twilight`. Nazwy binariów i celów C++ różnią się celowo. WebAdmin budować z lockfile, Node.js 22+, npm ci, npm run build i DC24H_INSTALL_WEBADMIN=ON wyłącznie na jednorazowym checkout; nie publikować zasobów. Przykład domyślnie nie instaluje WebAdmina.

Nie wykonywać cmake --install z prefiksem /usr lub /usr/local na istniejącym VPS ani rzeczywistego dpkg -i dla pakietów CI. Pakiet .deb jest nieaktywnym fixture, nie instalatorem produkcyjnym. Powtarzalna instalacja produkcyjna i kontrolowane aktualizacje należą do zadań etapu II.

## 3. Bezpieczny projekt aktualizacji i rollbacku systemd (niewykonany)

- Zachować użytkownika/grupę dc24h i ścieżki /etc/dc24h, /var/lib/dc24h, /run/dc24h, /var/log/dc24h; bez drugiego procesu zapisującego i cichych zmian uprawnień.
- Zweryfikować dostarczoną jednostkę dc24h-twilight.service przez systemd-analyze verify na kopii tymczasowej, z Conflicts=dc24h.service i AssertPathExists=/etc/dc24h/twilight-unit-migration-approved.
- Nie tworzyć markera ani nie włączać, uruchamiać czy zatrzymywać rzeczywistych jednostek. Próba systemd wyłącznie na zatwierdzonym jednorazowym VPS/VM/klonie z unikalnymi nazwami jednostek testowych do czasu osobnego planu przełączenia.
- Na izolowanym klonie z danymi syntetycznymi zapisać pierwotne hashe, UID/GID, tryby, ACL/xattrs, usługi i wersję bazy. Przed aktualizacją wykonać kopię i sprawdzić jej odtworzenie.
- Wymagać kontroli cold-start/checkpoint i fail-fast dla brakujących/błędnych kluczy, bazy, starego schematu, konfliktu jednostek, właściciela plików i przerwanej instalacji. Nie zakładać atomowej migracji prywatnego stanu v1→v2 ani rollbacku.
- Wstrzyknąć awarię pomiędzy przygotowaniem a aktywacją i dowieść odzyskiwalności starego binarium/usługi/stanu; przetestować rollback po udanej syntetycznej aktualizacji, odnotować zmierzone RPO/RTO i brak równoczesnej aktywności dwóch hubów.

## 4. Monitoring i warunki zatrzymania

Zapisywać syntetyczne/testowe CPU/RSS, FD/gniazda, częstotliwość restartów, ostrzeżenia/błędy dziennika i gotowość backendu, bez haseł, tokenów, kluczy prywatnych, rzeczywistego stanu i identyfikatorów użytkowników. STOP / NO-GO przy nieznanej aktywnej usłudze, niezgodności schematu/klucza, nieudanym odtworzeniu, zmianie uprawnień, równoczesnych jednostkach, nieudokumentowanym pominięciu testów, nierozwiązanym błędzie lub zmianie poza izolowanym prefiksem.

## 5. Warunki ukończenia

Etap II pozostaje otwarty do niezależnego wykazania na Debian 13, z dokładnym SHA i zanonimizowanymi dowodami SHA-256:

1. Rzeczywista inwentaryzacja VPS przejrzana przez OWNER, bez zmian produkcyjnych.
2. Powtarzalne buildy C++ i WebAdmin, czysta instalacja etapowa, --check-config i zgodna tożsamość binarium/API/statusu.
3. Izolowana instalacja systemd, konflikt starych/nowych jednostek i odmowa/akceptacja markera syntetycznego wyłącznie w jednorazowym OS.
4. Syntetyczna prywatna kopia, zweryfikowane odtworzenie, cold start, kontrolowana aktualizacja, wstrzyknięta awaria, fail-fast i rzeczywisty rollback zachowujący uprawnienia/ACL.
5. Monitoring, kryteria awarii/zatrzymania i zmierzone wyniki odzyskania.
6. GitHub-hosted CI dla dokładnego head SHA, testy negatywne i osobne OWNER STAGE II ACCEPTANCE oraz OWNER MERGE GO.

Nie oznacza to zgody na migrację produkcyjną, aktywację publicznego huba ani wystawienie WebAdmina; wymagają osobnych decyzji OWNER w Issue #10.

[Oryginał EN/US](../us/PUBLIC_STAGE_II_DEBIAN13.md).
