# Beta 0.8.x — Fix Pass 3, przegląd Etapu III (0.8.9–0.8.12)

**Zakres:** jednostka pracy 8 z [Issue #240](https://github.com/adrianf87/dc24h.eu-high-starter/issues/240). Ta sama gałąź `beta-0.8.x-stage-full`, jeden szkic PR #241, bez scalenia do chronionego `main`. Zachowujemy Etapy IV i V, nie dodajemy uprawnień ani nie zmieniamy schematu MariaDB v11 / formatu pięciu plików.

## Potwierdzone poprawki

1. **Podmiana ścieżki podczas kopii.** Pliki prywatne, wejście SQL/manifestu i rejestr zużytych manifestów są otwierane względem sprawdzonego deskryptora katalogu (`dir_fd`). Narzędzie sprawdza dwukrotnie wszystkie katalogi nadrzędne oraz tożsamość inode. Zmiana źródła nawet na plik o takim samym rozmiarze i treści podczas odczytu jest odrzucana. Zapis do innego katalogu wskutek podmiany dowiązania także jest blokowany.
2. **Niekanoniczne aliasy Node.** Odrzucone są dodatkowe ukośniki, końcowy ukośnik oraz `.`/`..` w katalogu prywatnym. Nadal trzeba zatrzymać procesy zapisujące przed odtwarzaniem; to nie jest atomowy mechanizm jądra `openat2`.
3. **Autentyczność i replay.** Zewnętrzny klucz HMAC i niezależnie zachowany rejestr pozostają poza backupem. Zmiana inode rejestru przed zaakceptowaniem kopii powoduje odmowę, bez dopisania zużycia lub resetowania historii.
4. **Gateway bez `tsx`.** Poprawiono wyścig w skrypcie CI przy szybkim zakończeniu procesu po SIGTERM. Wymagany pozostaje rozruch skompilowanego JS tylko z zależnościami produkcyjnymi na GitHub-hosted Ubuntu.
5. **Pakiet `.deb`.** Pozostają kontrolowane awarie `preinst` i `postinst`, test rzeczywistego downgrade i weryfikacja starej binarki. Wersja fikcyjnej awarii po rozpakowaniu po Etapie V to `0.8.20+ci3`.

## Szczegółowe źródła i mechanizmy

| Obszar | Dowód i poprawka |
| --- | --- |
| Kopia SQL + pięć magazynów | `stage1_recovery_bundle.private_hash` otwiera plik przez przypięty owner-only directory FD, dwukrotnie haszuje ten sam FD ograniczonymi porcjami i porównuje bieżący inode nazwy z otwartym FD. Negatywna regresja podmienia plik identycznymi bajtami i rozmiarem podczas haszowania. |
| Aliasy katalogu | Wspólne Python `private_directory_fd` dwukrotnie weryfikuje wszystkich przodków, przypina i ponownie kontroluje inode prywatnego katalogu; `dir_fd` dla prywatnych odczytów/zapisów oraz audit/replay snapshot I/O. Symlink przodka, zamiana podczas open(), alias .. i końcowy symlink oznaczają fail closed. Node odrzuca niekanoniczne kropki, powtarzane i końcowe ukośniki we wszystkich pięciu magazynach. |
| Manifest uwierzytelniony | Opcjonalny detached HMAC z niezależnie przypiętym key ID, klucz poza kopią. Rejestr anti-reuse otwierany przez zweryfikowany directory FD; przed przyjęciem pary bieżąca nazwa pod exclusive lock musi nadal wskazywać ten sam inode. Deterministyczna podmiana odrzucana bez resetu/przepisania rejestru. Obowiązkowe regresje schema/unknown-key, pair-digest tamper i replay. |
| Skompilowany gateway | Fixture CI instaluje tylko `npm ci --omit=dev`, wyklucza tsx/TypeScript/esbuild i uruchamia/restartuje skompilowany prywatny loopback gateway. Naprawiono szybkie zakończenie po SIGTERM, które mogło zostać przeoczone i prowadzić do nieaktualnego timeoutu. Nie dowodzi instalacji systemd. |
| Błąd pakietu | Zachowane CI-only postinst/preinst, uszkodzone archiwum, jawny dpkg reinstall poprzedniej wersji, inert service guard i hash/wersja poprzedniego binarium. Źródło pakietu beta-0.8.20 po Etapie V, wariant failed postinst 0.8.20+ci3. |
| Reautoryzacja po downgrade | Ponowne otwarcie historycznego C++ i MariaDB v11 ze stanem disabled account oraz osobna weryfikacja Node: TOTP/replay, revoked passkey, audyt i budżety. Rzeczywisty HTTP/browser login hasło+TOTP lub hasło+passkey przeciwko downgraded C++ nie jest wykonywany; pozycja odbioru otwarta. |

## Polecenia regresji

```sh
ctest --test-dir build --output-on-failure -R '^beta[.]08[.]fix[.]pass3$'
ctest --test-dir build --output-on-failure -R '^beta\.04\.stage4\.recovery$'
ctest --test-dir build --output-on-failure -R '^beta\.05\.stage1\.recovery\.pair$'
ctest --test-dir build --output-on-failure -R '^beta[.]08[.]recovery[.]auth$'
ctest --test-dir build -R "^beta\.07\.ci\.deb\.prototype$" --output-on-failure
cd webadmin
node --import tsx --test tests/remote-private-init.test.ts
npm run typecheck
npm run build:remote:ci
```

Pełny rollback pakietu C++/Node/Apache/MariaDB v11 i smoke skompilowanego gatewaya wykonuje `.github/workflows/stage4-ubuntu-vm-validation.yml` na trzech hosted Ubuntu. Negatywne testy Fix Pass są tam obowiązkowe przed zmianą pakietu. Lokalny `AF_UNIX listen EPERM` ani anulowany starszy run nie jest pozytywnym wynikiem.

## Granice nieudowodnione — nie zatwierdzać jako ukończone

- Weryfikacja SQL v11 i stanu TOTP/replay/passkey po downgrade **nie jest pełnym logowaniem hasło+TOTP ani hasło+passkey przez poprzednią binarkę**. Ten warunek akceptacji nadal wymaga osobnego rzeczywistego testu historycznego C++ z bramą HTTP/przeglądarką.
- Rozruch procesu gatewaya w CI nie oznacza instalacji i restartu przykładowej jednostki systemd. Nie ma zgody na instalację produkcyjną.
- Blokada SQL nie zatrzymuje zapisów w plikach Node. Do odzyskiwania należy zatrzymać wszystkie procesy zapisujące, wykonać wspólną kopię **MariaDB + pięć plików**, zachować oddzielny klucz i rejestr HMAC, sprawdzić kompletny manifest i przywracać do nowych katalogów.
- Nie ma gwarancji RPO/RTO, atomowej kopii na żywo, ochrony przed wrogimi jednoczesnymi zmianami katalogów poza izolacją ani certyfikacji fizycznych passkeys.

## Kontrola i przekazanie

Nowe testy negatywne: `tests/beta08_fix_pass3_tests.cpp` i `webadmin/tests/remote-private-init.test.ts`. Uruchamiaj wyłącznie GitHub-hosted Ubuntu **22.04/24.04/26.04** dla pełnej macierzy C++/Node/Apache/MariaDB/pakiet/Chromium/CodeQL. Dokładny commit SHA i odnośnik do nowego CI trafiają do PR #241. `pending` ani anulowany poprzedni przebieg nie oznacza sukcesu. Po push i potwierdzeniu uruchomienia CI zakończyć bez oczekiwania. Bez Debian, prywatnych runnerów, Xeon, merge, tagu, publikacji pakietu i wdrożenia.

Kontrole deskryptorowe Python nie zapewniają atomowego kernel walk Node `openat2(RESOLVE_NO_SYMLINKS)`; nie odtwarzać przy wrogich równoległych zmianach katalogu. HMAC dowodzi znajomości wspólnego klucza, nie niezaprzeczalnej tożsamości podpisującego. Utrata lub korupcja zewnętrznego rejestru anti-reuse blokuje przyjęcie, nie wolno go automatycznie inicjalizować ponownie. Nie używać kluczy produkcyjnych. [Oryginał EN/US](../us/BETA_0.8_FIX_PASS_III.md).
