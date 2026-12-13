# beta-0.9.x — Etap III (0.9.9–0.9.12): stara autoryzacja, dirfd, restore, systemd

Status: **implementacja do przeglądu; wynik hostowanego CI nie jest jeszcze
znany ani zatwierdzony**. Zgłoszenie Ownera:
[#242](https://github.com/adrianf87/dc24h.eu-high-starter/issues/242).
Jedna gałąź `beta-0.9.x-stage-full`, istniejący szkic PR #243 do chronionego
`main`. Ten etap nie obejmuje Etapu IV, mergowania ani wydania.

## 0.9.9 — Rzeczywiście zainstalowany historyczny C++

Na jednorazowych runnerach Ubuntu 22.04/24.04/26.04 kompilujemy osobno
`dc24h` i `dc24h-account-admin` z przypiętego źródła beta-0.5.16. Oba pliki
są w unikalnie nazwanej jednorazowej testowej paczce dpkg. Przeprowadzamy rzeczywistą instalację starej
wersji, aktualizację, nieudaną aktualizację przed i po rozpakowaniu oraz
**downgrade do starej paczki**. Sprawdzamy dpkg-query, dokładne bajty/SHA-256 binariów, historyczne --version, własność jednostki i brak jej aktywacji.

Po odtworzeniu osobnej MariaDB v11 i pięciu prywatnych plików (para sześciu
składników, manifest, niezależny HMAC, księga jednokrotnego użycia) wykonujemy
**drugi, niezależny test odtworzenia**. Wykorzystuje on program
`dc24h-account-admin` *wprost z katalogu zainstalowanej starej paczki* (`/usr/lib/dc24h-high-starter-ci-fixture/dc24h-account-admin`) w `tests/beta06_authenticated_api_process_tests.cpp`,
rzeczywisty Node, HTTPS/Apache i Chromium z wirtualnym WebAuthn. Weryfikuje
logowanie hasło+TOTP, hasło+passkey, granty, odmowę starej sesji, ponowne
logowanie po restore i odmowę cofniętego klucza po restarcie. Aktualny C++ hub tylko seeduje i udostępnia read-only status. Nie zastępujemy
starego C++ aktualnym programem administracyjnym. Niezgodny protokół, timeout lub odmowa poświadczeń to czerwony job CI, nie cichy skip. Pary SQL/prywatnych plików obu prób są
oddzielnymi danymi testowymi.

## 0.9.10 — Prywatne pliki Node przez deskryptor katalogu

Otwieranie, inspekcja, podmiana i fsync plików MFA seed/replay, passkey, audytu, limitów i integralności z `withPinnedPrivateParent`
działają przez przypięty deskryptor katalogu w Linuksie:
`/proc/self/fd/<dirfd>/<nazwa>`, `O_DIRECTORY`, `O_NOFOLLOW`, sprawdzanie
tożsamości inode katalogu przed i po operacji, rename w tym samym katalogu, własność oraz prawa `0700`/`0600`.
Test celowo zamienia katalog nadrzędny na symlink w trakcie operacji;
zamiennik nie może zostać otwarty, a wykryta podmiana kończy się odmową.
To technika Linuksa oparta na procfs, **nie** przenośne `openat2` ani pełna
obrona przed złośliwym procesem tego samego UID. Zachowane kontrole inode, owner, nlink, rozmiaru i digestu pliku. Brak /proc, flag katalogu lub uprawnień jądra ma kończyć start/użycie odmową (fail closed).

## 0.9.11 — Spójne sześć składników i blokada powtórnego restore

Analiza wierszy migracji SQL v11 strumieniuje przez przypięty Linux directory FD i sprawdza tożsamość pliku po parsowaniu i wykrywa
podmianę pliku nawet na bajtowo identyczny w trakcie odczytu. Testy obejmują
wszystkie sześć składników, manifest, odrębny klucz HMAC i podpis, księgę
jednorazową, uszkodzony plik replay, inną generację źródeł i pusty katalog
docelowy. Preflight **nie** tworzy celu SQL i nie wykonuje importu SQL; prywatny restore zapisuje nowy cel: robi to odrębna, izolowana
MariaDB runnera po zatrzymaniu writerów i pełnej autoryzacji pary. Nie
uznajemy surowych plików za samodzielnie uwierzytelnione.

## 0.9.12 — Prawdziwy systemd i dpkg, ale tylko w CI

Stary program administracyjny z paczki jest uruchamiany jako tymczasowa
jednostka systemd, na uprawnieniach runnera, z odizolowaną siecią i wyłącznie
gniazdem Unix (`AF_UNIX`, `PrivateNetwork=yes`), w systemowej jednostce transient bez uprawnień root; sprawdzamy start, restart, odpowiedź API, stop i właściwości
sandboxu. Skompilowany Node z zależnościami **wyłącznie produkcyjnymi**
przechodzi osobny start/restart/stop w tymczasowej jednostce systemd. Jego
jedyny port TCP musi być przypięty do `127.0.0.1`, pliki stanu są prywatne,
a konfiguracja znajduje się w prywatnym pliku środowiska. Po awarii wszystkie tymczasowe jednostki są stop/reset. Nie uruchamiamy
usług produkcyjnych ani nie włączamy nieaktywnej jednostki paczki CI.

## Wymagane bramki przed dalszym etapem

1. Trzy pełne macierze GitHub-hosted Ubuntu 22.04, 24.04, 26.04 dla
   **dokładnego końcowego SHA**; bez pominiętych/przerwanych testów.
2. Dane `beta07-dpkg-rollback.json`, `beta09-systemd-node.json` oraz
   `beta09-stage3-gate.json`, powiązane z tym samym SHA/obrazem; zero haseł,
   tokenów, ciasteczek, zrzutów prywatnej bazy i surowych logów.
3. Niezależna akceptacja Ownera po inspekcji wyniku; **nie merge**, nie
   publikacja, nie migracja produkcyjna i nie publiczny listener.

Na moment przekazania lokalne regresje przechodzą, natomiast wynik
GitHub-hosted CI jest **oczekujący**, nie „zielony”.

### Pochodzenie dowodów

Workflow `.github/workflows/stage4-ubuntu-vm-validation.yml` wymaga wcześniejszych regresji, natywnych testów C++ odzyskiwania i weryfikacji raportów, TypeScript dirfd unit oraz rzeczywistych prób systemd C++/Node. `beta07-dpkg-rollback.json` poświadcza zainstalowane stare maintenance binary, historyczne auth, niezależne recovery i realne C++ systemd. `beta09-systemd-node.json` jest zapisywany dopiero po udanym start/restart, kontroli loopback i stop Node systemd. `beta09-stage3-gate.json` wiąże faktycznie wykonane agregaty z exact source SHA i obsługiwanym obrazem Ubuntu; brak/wrong-head/partial odrzucane. Wymaga ochrony niezależnego klucza i rejestru oraz zatrzymania writerów. Nawet sukces CI nie zezwala na produkcyjne dpkg/systemd/rollback ani merge/release; Owner musi odrębnie sprawdzić końcową matrycę i zezwolić na następny krok.

## Kolejny Fix Pass — MariaDB, odzyskiwanie danych i systemd

- Wstępna kontrola eksportu SQL porównuje teraz **nazwy i SHA-256 wszystkich
  11 migracji** z zaufanym katalogiem SQL projektu, a nie jedynie liczbę
  wierszy i status `applied`. Niepoprawna para odtworzeniowa jest odrzucana
  przed importem. Nadal wymagamy sprawdzenia schematu w prawdziwej MariaDB
  i C++ po odtworzeniu.
- Walidator pięciu plików prywatnych egzekwuje zgodny z C++ zakres podpisanych (signed) 64-bitowych
  identyfikatorów kont w pliku sekretów TOTP i dzienniku anty-replay, tak jak wcześniej passkey; nieużywalne ID nie może być certyfikowane jako odzyskiwalna kopia.
- Test systemd historycznego C++ odczytuje **rzeczywiste** właściwości
  ochrony home/kernel i dopuszczalnej wyłącznie rodziny AF_UNIX.
  Tymczasowa jednostka Node dodatkowo sprawdza effective address-family/private-device/kernel i odrzuca
  każdy nasłuch IPv6 na badanym porcie, również przy prawidłowym IPv4.
- Wszystkie nowe przypadki negatywne należą do macierzy GitHub-hosted
  Ubuntu 22.04/24.04/26.04. Nie zmieniamy produkcyjnego schematu v11,
  działającej bazy, zainstalowanych usług, kluczy ani manifestów. Kontrola
  offline nie jest zgodą Ownera na produkcyjny restore lub migrację
  uwierzytelniania integralności magazynów.

[Oryginał EN/US](../us/BETA_0.9_STAGE_III.md).
