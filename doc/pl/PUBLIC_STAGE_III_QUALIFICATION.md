# Raport kwalifikacji publicznego ADCS — etap III

**ETAP III — ODBIÓR OCZEKUJE NA AKTUALNE CI I FORMALNĄ DECYZJĘ OWNER.**

**Zmiana zakresu OWNER (27.11.2026):** niezależne publiczne testy DNS A/PTR i ADCS dla najnowszego SHA, interaktywny realny DC++ oraz dodatkowe testy zapory/portów Contabo usunięto z warunków ukończenia. Nie wykonywać ani nie przypisywać PASS. Kontrolowany restart VPS/ADCS nadal wyłączony. Pozostaje istniejące GitHub-hosted CI, formalne OWNER STAGE III ACCEPTANCE GO i osobne OWNER MERGE GO. Poniższe wyniki historyczne służą identyfikowalności.

| Zakres | Tożsamość |
| --- | --- |
| Zgłoszenie | [Issue #10](https://github.com/adrianf87/dc24h.eu-twilight/issues/10) |
| Baza chronionego main | 9c51c5e1a6b39b20d738fc0d1abb552d3c32b56b |
| Gałąź kandydata | test/stage3-public-adcs-final-qualification |
| Endpoint gości | adcs://server-747585786.dc24h.eu:1512, 62.171.156.32 |
| Jednostka produkcyjna | dc24h-stage3-adcs.service, Debian 13 |
| Aktywacja historyczna | [Run 45862581211](https://github.com/adrianf87/dc24h.eu-twilight/actions/runs/45862581211), początkowy TLS i dwa logowania na wdrożonym SHA |

Runner Debian 13 i workflow wdrożenia usunięto w [PR #23](https://github.com/adrianf87/dc24h.eu-twilight/pull/23). Workflow wyłącznie GitHub-hosted Ubuntu; VPS to cel usługowy, utrzymanie przez upoważnionego operatora w osobnym oknie.

**Decyzja OWNER 26.11.2026:** kontrolowany reboot i celowy restart/odzyskanie działającej jednostki usunięto z etapu III. Nie uruchamiać i nie traktować braku wyniku jako BLOCKED, FAIL, PENDING, NOT TESTED lub PASS. Odzyskanie po restarcie/reboot pozostaje niezweryfikowane; OWNER akceptuje ryzyko dla tego etapu. Przyszłe odnowienie certyfikatu lub incydent to odrębne utrzymanie.

## Deklaracja domeny i dowody A/PTR

27.11.2026 (Europe/Warsaw) OWNER zadeklarował własność dc24h.eu, przedstawił wynik forward server-747585786.dc24h.eu → 62.171.156.32 i reverse 62.171.156.32 → server-747585786.dc24h.eu oraz zrzut Contabo Reverse DNS Management. [Zanonimizowany rejestr](PUBLIC_STAGE_III_OWNER_DNS_AND_CI.md).

**DNS ZONE CONTROL VERIFIED — PASS:** unikalny TXT, dokładny token i TTL 300, niezależnie zaobserwowany w Google Public DNS i Cloudflare DNS 26.11.2026 23:39:32 UTC; późniejszy zrzut OWNER potwierdza rekord. Tożsamość abonenta/rejestratora OWNER-ATTESTED, nie sprawdzona niezależnie. Test dns.ptr.forward-confirmed pozostaje w kodzie, ale nie jest bramką; nie uruchamiać osobno.

## Matryca dowodów

Wstępny stan przed przeglądem dokładnego commita; korzystać z matrycy Markdown i artefaktów sprawdzanego SHA.

### Regresja systemd na runnerze

[Run f1771b1](https://github.com/adrianf87/dc24h.eu-twilight/actions/runs/45893716889) wykazał błędy systemd.sandbox na wszystkich trzech obrazach Ubuntu. Logi [etapu IV](https://github.com/adrianf87/dc24h.eu-twilight/actions/runs/45893716980) i [C++ Debug/Release](https://github.com/adrianf87/dc24h.eu-twilight/actions/runs/45893716891) pokazują odmowę nieuprzywilejowanemu runnerowi przy /root lub pliku w katalogu stanu 0700. Brak zależnych pakietów loopback/public i niepowodzenie timing/summary po błędach CTest.

Poprawka używa narzędzi systemowych runnera do weryfikacji dokładnych tymczasowych ścieżek, właściciela i trybu pliku. Zachowano próby zapisu w /root, /etc, /usr i czyszczenie; regresja pokrywa brak pliku, obecność i odmowę dostępu ścieżką narzędzi hosta. Zastępczy commit wymaga własnej matrycy Ubuntu i dowodów.

### Fixture TLS Ubuntu 22.04

[Run e8c4d51](https://github.com/adrianf87/dc24h.eu-twilight/actions/runs/45896074528) przeszedł pełne trzy matryce CTest/systemd, loopback dwóch klientów, stabilność, publiczny TLS i ekspozycję. Pozostał błąd fixture TLS Ubuntu 22.04; brak pakietów public ncdc/two-client spowodował błąd bramki.

Dwa syntetyczne CA miały wspólną nazwę podmiotu. OpenSSL 3.0.2 w reprodukcji loopback zwrócił kod 30 (niezgodność identyfikatorów klucza authority/subject); OpenSSL 3.5.9 kod 20 (local issuer not found). Teraz różni wystawcy, wymagany kod 20 dla obcego leaf i pozytywny test tego samego leaf z własnym CA. Daty i hostname zachowują własne kontrole. Diagnostyka ograniczona do kodu i kontrolowanego opisu. Nowy commit wymaga własnych dowodów.

### Lista odbioru (stan historyczny)

| Wymaganie | Dowód dla dokładnego commita | Stan początkowy |
| --- | --- | --- |
| C++ build, CTest, konfiguracja, bezpieczeństwo, tożsamość binarium | Trzy Ubuntu, offline, rejestr operatora | NOT TESTED w raporcie |
| Sandbox uprzywilejowanych narzędzi i jednostka | Trzy Ubuntu, sandbox | NOT TESTED |
| Dwóch gości, tożsamości, czat, SCH, routing wyników, CTM/RCM, reconnect | two-client na GitHub-hosted Ubuntu | Standardowe CI |
| Obcy CA, błędny SAN, ważność, błędny/stary KEYP, rotacja/rollback | tls-fixtures, syntetyczne certyfikaty | NOT TESTED |
| Niepoprawne i zbyt duże ramki, nieobsługiwane komendy, pola/kolejność, SID, duplikaty, uprawnienia i ujawnianie | Izolowany CTest oraz polityka czat/wyszukiwanie | NOT TESTED |
| 20 cykli, 10 powrotów po odmowie, idle/rejoin, przerwanie TLS i deskryptory | stability, loopback Ubuntu | NOT TESTED |
| 30 minut publicznej obserwacji, cykle i reconnect | Historyczny rozszerzony run OWNER | NOT TESTED |
| Deklaracja OWNER i świeży TXT | [Dowód DNS](PUBLIC_STAGE_III_OWNER_DNS_AND_CI.md) | DNS ZONE CONTROL VERIFIED — PASS; abonent OWNER-ATTESTED |
| Usługa, SSH, inwentarz tylko do odczytu | Rejestr operatora Debian 13 | PASS w zapisanym zakresie |
| Faktyczna wymiana i odtworzenie pary Let's Encrypt | [Runbook](PUBLIC_STAGE_III_CERTIFICATE.md) | NOT TESTED |

Negatywne testy wykorzystują istniejące CTest składni ADC, SID/tożsamości, logowania, autoryzacji, bezpieczeństwa wyszukiwania, zamykania klienta, statusu protokołu, limitów połączeń/wiadomości. Kontrolowane błędy wejścia, częściowe wiadomości i przerwanie TLS na loopback; publiczne zadania historycznie ograniczały ruch gości.

## Dowody ekspozycji i certyfikatu

Historyczne źródło zewnętrzne sprawdza TCP 1512 i pojedynczo 1511, 3000, 3306, 5173, 5432, 6379, 8000, 8080, 9090. Odmowa, timeout i nierozstrzygający błąd różnią się; timeout dotyczy dostępności z danego runnera podczas testu. Pełna ocena wymaga inwentarza zapory dostawcy i hosta. Zatwierdzone wyjątki: ADCS 1512, ograniczone SSH i istniejące HTTPS/ACME; OWNER zapisuje wyjątki i wyklucza WebAdmin/development/internal admin z tras HTTPS. Migracja kont/bazy poza zakresem.

Kontrola publicznego certyfikatu: systemowe zaufanie, dokładny SAN/SNI, niezależne fingerprinty OpenSSL/Python. ncdc osobno KEYP z fingerprintem po zweryfikowanym TLS; rzeczywisty pin przekazuje OWNER niezależnie uwierzytelnionym kanałem. Syntetyczne certyfikaty tylko na loopback. Odnowienie przez operatora według runbooka.

## Dowody Debian 13.8 zatwierdzone przez OWNER

Lokalne kontrole 26.11.2026 UTC: dc24h-stage3-adcs.service jako dc24h-stage3, wdrożone beta-0.9.20 z 7bd5600ea55c1914cf156f48d6a2250a64b6fa0f. Binarium na dysku i działające: SHA-256 f31795e77661fd03f68c8c6b51e7d6fd8a11ed776fe5319111101cb64b562082. Nie utożsamiać z SHA testowanego kandydata.

| Kontrola | Status | Dowód |
| --- | --- | --- |
| Jednostka i konfiguracja tylko do odczytu | PASS | Aktywna, check-config na koncie usługi, brak drop-in i automatycznych restartów; tylko ADCS, wyłączona baza, uwierzytelnianie rejestrowanych i API |
| Lokalny DNS/nasłuch | PASS | Obie nazwy certyfikatu na bezpośrednim IPv4 62.171.156.32; 1512 słucha, 1511 nie, MariaDB loopback |
| Trasy administracyjne HTTPS z VPS | PASS | HTTP 404 dla /remote.html, /remote/v1/summary, /admin-api/v1/status i /api/v1/status |
| Niezależny publiczny TLS, porty i goście | PASS historyczny | 7c961238066e3de2bef5ab9303fd3945a4b85157, Ubuntu 24.04, TCP, ncdc, dwóch gości; [dowód](https://github.com/adrianf87/dc24h.eu-twilight/actions/runs/45898438109/artifacts/15154663771) |
| Rozszerzona stabilność OWNER | PASS historyczny | Ten sam SHA, 20 cykli, 19 reconnect tej samej tożsamości, 1800 s dwóch sesji; [dowód](https://github.com/adrianf87/dc24h.eu-twilight/actions/runs/45900205211/artifacts/15157510321) |
| Deklaracja i niezależny TXT | DNS ZONE CONTROL VERIFIED — PASS | Prywatne zrzuty, zgodny TXT Google/Cloudflare 26.11.2026 23:39:32 UTC i późniejszy zrzut OWNER |
| Najnowszy SHA A/PTR/ADCS i ingress dostawcy | EXCLUDED BY OWNER | Nie wykonywać, ryzyko ekspozycji nierozwiązane, nie PASS |
| Certyfikat i końcowy TLS z VPS | PASS | Zgodny fingerprint wdrożonego leaf i lineage, oba klucze pasują, CA/SAN/hostname poprawne, TLS 1.3; Let's Encrypt YE2, ważny do 16.02.2027 02:56:52 UTC; SHA-256 518618f863566cbb4195645e48daa6c9a30bdb6d9f29d64a8999b5e1d248de6a |
| Konfiguracja odnowienia i staging ACME | PASS | Profil Apache authenticator/installer, Certbot 4.0.0 staging dry run z istniejącym webroot i dwoma SAN, prywatnym stanem i wyłączonymi hookami katalogowymi; niezmienione fingerprint i procesy |
| Staging restore i zły klucz | PASS | Kopia byte-exact odtworzona i zwalidowana jako konto usługi; checker odrzucił zły klucz i przyjął dobrą parę; hub aktywny |
| Przyszłe odnowienie Apache i wymiana/rollback produkcyjny | OUT OF STAGE III SCOPE | Staging webroot, aktualna para ważna; osobne utrzymanie, kontrolowany restart nie jest bramką |
| Realny DC++ niezależnie | EXCLUDED BY OWNER | Bez testu i bez interoperability PASS |

PR/push do main generują dowody izolowanego Ubuntu dla dokładnego SHA; publiczne testy OUT OF SCOPE BY OWNER. Wcześniejsze snapshoty i stabilność są historyczne.

## Przegląd dowodów

[Workflow przed scaleniem](PUBLIC_STAGE_III_PREMERGE.md). Pobrać stage3-qualification-report-<attempt> i wskazane pakiety przypadków z dokładnej próby. Każdy zawiera JSON, JUnit, zanonimizowany log i SHA256SUMS. Zadanie sprawdza zawartość, SHA, obraz runnera, run ID, próbę i inwentarz. Porównać opublikowany digest artefaktu przy pobraniu; zachować przejrzane kopie wraz z dowodami ręcznymi.

Issue #10 oczekuje istniejącego CI dla rzeczywistego head PR #24 i jawnego OWNER STAGE III ACCEPTANCE GO. Osobny OWNER MERGE GO przed scaleniem. Wycofanych testów DNS/ADCS, DC++, Contabo i restartów nie wykonywać ani nie przywracać jako bramek.

[Oryginał EN/US](../us/PUBLIC_STAGE_III_QUALIFICATION.md).
