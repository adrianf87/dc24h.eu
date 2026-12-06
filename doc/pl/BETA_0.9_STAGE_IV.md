# Beta 0.9.13–0.9.16 — Etap IV: niezawodny audyt i prywatna diagnostyka

Zakres: [Issue #242](https://github.com/adrianf87/dc24h.eu-high-starter/issues/242), wspólna gałąź `beta-0.9.x-stage-full`, roboczy PR #243. Etap IV jest oddzielnym zadaniem; nie oznacza akceptacji Etapów II/III ani zgody na migrację audytu. Sekwencja etapów i integracja wymagają final-head check; przekazanie nie pozwala na reset audytu, tag ani zmianę prywatnych magazynów. Zachowujemy ochronę `main` i zasadę oddzielnej decyzji OWNER przed wdrożeniem.

## 0.9.13 — projekt ciągłości audytu, bez uruchamiania rotacji

Aktywny `remote-audit-store.ts` ma nadal **8 MiB**, numerację od 1 i niekluczowany łańcuch SHA-256 previous/digest, jest ograniczony i blokuje autoryzowane operacje po błędzie. Istniejące `remote-audit-archive.ts` zachowuje archiwum **bez** zerowania źródła i bez zwalniania limitu ani dowodzenia, że operator faktycznie zatrzymał writera. Nowy zapis od numeru ostatniego rekordu nie jest obecnie obsługiwany w produkcyjnej bramce.

Proponowana procedura, której **nie wolno wykonać na produkcji bez osobnej zgody OWNER**:

1. Zatrzymać wszystkie procesy Node zapisujące audyt i chronione jednostki usług, zweryfikować ich zatrzymanie i utrzymać wyłączną blokadę konserwacyjną i sprawdzić budżet wolnego miejsca preflight. Potwierdzić spójną generację prywatnych pięciu magazynów oraz kopii MariaDB.
2. Zweryfikować cały łańcuch, inode, skrót i rozmiar źródła. W prywatnym katalogu pod unikalną nazwą utworzyć niezmienne archiwum, wykonać `fsync` pliku i katalogu, nie usuwać oryginału, ponownie sprawdzić oba. Brak lub niezgodność archiwum kończy procedurę odmową.
3. Zatwierdzić niezależnym kluczem OWNER punkt kontrolny: skrót archiwum, końcowy numer i skrót łańcucha, generację, skrót poprzedniego punktu i identyfikator klucza. Odrębnie zatwierdzić monotoniczny anti-reuse ledger przed uwierzytelnieniem jakiegokolwiek nowego writera.
4. Dopiero po atomowej, crash-recoverable publikacji metadanych i zatwierdzeniu przez OWNER utworzyć wersjonowany nowy dziennik kontynuujący numerację i poprzedni skrót. Każdy przerwany krok, utracone archiwum, ponownie użyta generacja, częściowy checkpoint, brak/błędny klucz, symlink, istniejący cel lub `fsync` z błędem oznacza **odmowę autoryzacji**, nie pusty reset; odzyskiwanie tylko zgodnego checkpoint+archive+ledger.

W `webadmin/tests/beta09-audit-continuity.ts` znajduje się **wyłącznie testowy prototyp w pamięci** weryfikujący dwa kolejne segmenty, numerację i powiązanie previous-checkpoint; bez CLI, remote route, zapisu plików ani crash-atomic transaction. Nie jest importowany przez bramkę, nie modyfikuje plików produkcyjnych i nie daje prawa uruchomienia rotacji.

## 0.9.14 — klucz i zabezpieczenie przed podrobieniem

Prototyp wiąże HMAC-SHA256 ze skrótem całego archiwum, końcówką łańcucha, numeracją, poprzednim punktem i generacją. Testy odrzucają podmianę na plik tej samej długości ze świadomie przeliczonym zwykłym SHA-256, obcy klucz, brak archiwum i cofnięcie generacji. Publiczny 128-bitowy identyfikator klucza OWNER jest wyprowadzany przez HMAC z oddzielnym kontekstem, a nie przez szybki, niekluczowany skrót materiału klucza. Klucz w testach jest **sztuczny**, jednorazowy 32-bajtowy; replay odrzucany wobec niezależnie dostarczonej minimalnej generacji.

Przed włączeniem rozwiązania OWNER musi osobno ustalić: przechowywanie klucza poza pięcioma magazynami, rotację/utratę klucza, sprzętowy lub oddzielnie zapieczętowany rejestr generacji i anti-rollback anchor, spójność po restarcie maszyny, migrację v1→v2, procedurę awaryjnego odzyskania, zgodność z kopią zapasową i zasady wyłączności zapisu, zakres uprawnień/stop-window i pojemność wolumenu. Sam HMAC nie zapewnia niezaprzeczalności. Przejęcie klucza albo równoczesna podmiana lokalnego rejestru i plików przez uprzywilejowaną osobę pozostaje ryzykiem.

## 0.9.15 — bezpieczne testy błędów dysku

Dodany workflow `beta09-stage4-storage.yml` z exact PR-head checkout, Node 22 i bez uploadu surowych raportów dla **GitHub-hosted Ubuntu 22.04, 24.04, 26.04**, bez Debiana i prywatnych serwerów Xeon:

- Tworzy tymczasowy `tmpfs` o wielkości **4 MiB** i napełnia go aż do rzeczywistego błędu jądra **ENOSPC**. Test wymaga odmowy zapisu audytu i blokady kolejnych prób.
- Z wykorzystaniem kompilowanej tylko do testów biblioteki `LD_PRELOAD` zwraca **EIO** przy `fsync` dokładnego testowego pliku; wynik i wszystkie retry muszą odmówić; bajty page-cache po EIO nie dowodzą trwałości.
- Zabija testowy proces `SIGKILL` po poprawnym `fsync` bez zamykania deskryptora, po restarcie parsuje i kontynuuje poprawny łańcuch. Nie symuluje to awarii **w trakcie** `fsync` ani przejścia systemd/dpkg.
- Ponawia testy uprawnień `0600`, symlinków, podmiany inode, uszkodzonych rekordów i limitu.

Katalog i montowanie są izolowane w `$RUNNER_TEMP`, chronione znacznikiem i kontrolą Linux tmpfs magic, sprzątane po pracy. **Nie publikować surowego audytu, kluczy ani kopii magazynów**. Jeśli GitHub runner odmówi montowania, test ma zakończyć się błędem — nie wolno oznaczyć ENOSPC jako zaliczone. Lokalnie bez montowania jest pomijany.

## 0.9.16 — stan C++/Node i dostępność EN/PL

Powtórzone testy świeżości C++, restartu i prywatnej historii. Powtarzane są gateway/incident-journal/parser/security-monitor regressions. Rozszerzony Playwright zaczyna ze starszym source age C++ i zachowanym not-live incydentem, po czym sprawdza, że przy wstrzymanym odświeżaniu po wyczerpaniu **45-sekundowego** limitu znikają również **zachowane zdarzenia historyczne** — nie tylko aktywne liczniki. Komunikaty EN i PL informują o wygaśnięciu i nie przedstawiają starych dowodów jako zdrowego stanu. Klawiatura i lokalne potwierdzenie nie wysyłają operacji do huba ani nie przyznają uprawnień.

## Odbiór i dalsze kroki

Nie uruchamiać produkcyjnej rotacji, zmiany formatu, migracji kluczy, release, merge ani wdrożenia. Wymagane są wyniki CI na **dokładnym SHA** dla GitHub Ubuntu 22/24/26 oraz pełna integracja z pozostałymi etapami (C++, Node, Chromium, VM/systemd, odtwarzanie, narzędzia bezpieczeństwa). Lokalnie dostępne Node, TypeScript i no-mount fault tests bez poświadczeń. Faktyczne ENOSPC i browser wymagają exact-head hosted evidence oraz integracji z nieukończonymi II/III. Brak/skipped/failed/wrong commit blokuje odbiór; samo uruchomienie CI nie oznacza akceptacji. Zgodnie z OWNER po wypchnięciu zmian **zakończyć pracę bez oczekiwania i odpytywania o wyniki**.

## Kolejny Fix Pass — audyt, pliki prywatne i awarie dysku

- Archiwizacja audytu przypina wszystkie katalogi oraz plik źródłowy,
  odrzuca symlinki i FIFO, sprawdza granice kopii i jej tożsamość przed
  publikacją. Nowe **atomowe publikowanie przez hard-link w tym samym katalogu bez nadpisywania** zwraca
  `EEXIST`, jeśli w międzyczasie powstanie plik docelowy. Oryginalny
  łańcuch pozostaje nietknięty.
- Opcjonalny dziennik incydentów stosuje te same operacje na przypiętym
  deskryptorze katalogu do odczytu, inicjalizacji, częściowego zapisu, rename, cleanup i parent `fsync`; weryfikuje tożsamość deskryptora/ścieżki po odczycie.
  Podmiana katalogu lub pliku kończy się odmową i nie może skierować zapisu
  do obcego katalogu.
- Dodatkowe izolowane testy wywołują rzeczywiste **EIO podczas `fsync`** częściowego
  archiwum i dziennika; wymagają braku fałszywego sukcesu, usunięcia
  pozostałości po nieudanym zapisie i zachowania oryginalnych danych.
  Istniejące próby audytu `ENOSPC`, `EIO` i post-fsync `SIGKILL` pozostają w CI.
- Nadal nie włączamy wersjonowanej rotacji audytu, podpisanego checkpointu, crash-atomic transakcji sześciu magazynów, live restore ani zmiany limitu 8 MiB. Wymagana jest osobna decyzja
  Ownera i dowody CI z dokładnego SHA na GitHub-hosted Ubuntu.

[Oryginał EN/US](../us/BETA_0.9_STAGE_IV.md).
