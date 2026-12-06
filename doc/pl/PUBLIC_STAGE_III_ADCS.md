# Wdrożenie publiczne, etap III — ekspozycja ADCS i weryfikacja tożsamości (P0)

**ARCHIWALNY PLAN — ZASTĄPIONY W ZAKRESIE ODBIORU ETAPU III (OWNER, 2026-11-27).** Nie jest aktualną listą odbioru. OWNER wyłączył dodatkowe niezależne testy publicznego DNS A/PTR i ADCS dla najnowszego SHA, rzeczywistego klienta DC++ oraz zapory/routingu/portów Contabo. **Nie wykonywać ani nie zlecać tych testów w etapie III.** Nadal wyłączone są kontrolowany restart VPS i działającej usługi ADCS. Pozostaje istniejące CI GitHub-hosted Ubuntu. Formalna decyzja `OWNER STAGE III ACCEPTANCE GO` i odrębna decyzja `OWNER MERGE GO` są nadal obowiązkowe. Poniższe czynności opisują wyłącznie historyczny plan przedwdrożeniowy lub przyszłe, odrębnie zatwierdzone prace utrzymaniowe; nie są poleceniami do wykonania w ramach aktualnego Etapu III. Obowiązuje [aktualny zakres kwalifikacji](PUBLIC_STAGE_III_QUALIFICATION.md).

**Śledzenie:** [Issue #10](https://github.com/adrianf87/dc24h.eu-twilight/issues/10), etap III.
**Status:** historyczny plan; OWNER później potwierdził publiczny dostęp gości ADCS, bieżąca dostępność wymaga niezależnego sprawdzenia.
**Baza:** chroniony main 7e46787c8a0a901fa08b5af6bb3cac7c8eb77a2d po [odbiorze etapu II](https://github.com/adrianf87/dc24h.eu-twilight/issues/10#issuecomment-7195123564).
**FQDN OWNER:** server-747585786.dc24h.eu; rekord A, kontrola strefy i certyfikat w chwili planowania niezweryfikowane.
**IPv4 OWNER:** 62.171.156.32, adres zgłoszony dla VPS Debian 13; bezpośredni przydział/NAT i dostępność zewnętrzna wymagają weryfikacji.
Poprzedni runner VPS usunięto; Debian 13 jest oddzielnym celem usługowym. CI wyłącznie GitHub-hosted Ubuntu bez dostępu do systemd i kluczy VPS.
**Wycofany cel, nigdy nie używać:** 51.255.80.233 / server-759505093.dc24h.eu.

OWNER zlecił aktywację publicznego ADCS w nowym celu. Runbook nie zmienia zapory, ACL dostawcy, DNS, klucza TLS, jednostki, procesu ani nasłuchu. Przykładowy systemd wymaga osobnego markera migracji i zgody OWNER; nie tworzyć markera ani nie włączać jednostki lub zatrzymywać starszej usługi podczas planowania.

## 1. Decyzje OWNER i blokujące zależności

OWNER wskazał host i zatwierdził ADCS/TLS TCP 1512 dla gości. Przed jakimikolwiek zmianami należało zapisać i niezależnie zweryfikować poniższe decyzje. Sam wniosek OWNER nie dowodzi spełnienia warunków TLS, poświadczeń, zapory ani możliwości rollbacku. Historyczna matryca przed zmianami:

| Decyzja / dowód | Wymaganie | Stan historyczny |
| --- | --- | --- |
| IPv4 publiczny | 62.171.156.32, przydział/NAT | Niezweryfikowany bind/routing |
| Nazwa hosta | server-747585786.dc24h.eu, rekord A i SAN | Niezweryfikowane |
| Kontrola DNS | Udokumentowana kontrola wybranej strefy DNS i planowany TTL | BLOCKED |
| Ścieżka sieciowa | Przydział lub NAT i dostępność zewnętrzna | BLOCKED |
| ADCS | TCP 1512 | OWNER zatwierdził wyłącznie publiczny ADCS; stan rzeczywistej zapory i nasłuchu niezweryfikowany |
| ADC bez TLS | Brak publicznego TCP 1511 | OWNER zatwierdził transport wyłącznie ADCS/TLS, goście mogą korzystać ze zweryfikowanego transportu szyfrowanego |
| Certyfikaty | Publiczny CA, SAN, łańcuch, klucz, właściciel odnowienia/restartu | BLOCKED |
| Testy zewnętrzne | Niezależna sieć OWNER, ograniczony zakres | BLOCKED |
| Aktywacja | Usługa, host, port, SHA, certyfikat, goście, fallback i rollback | Historyczne; utrzymanie poza CI |

Wartość wewnętrzna server.name = dc24h.eu-twilight nie jest nazwą DNS i nie stanowi tożsamości certyfikatu, Origin ani WebAuthn RP ID. Publiczny WebAdmin to osobna decyzja.

Nazwa serwera wyświetlana przez WebAdmin i C++ jest wartością konfiguracyjną aplikacji; podobieństwo jej tekstu do domeny nie jest podstawą do wystawienia certyfikatu ani wyboru Origin lub RP ID. Zgoda na publiczny transport ADCS dla gości nie oznacza zgody na udostępnienie panelu administracyjnego w Internecie.

## 2. Możliwości i ograniczenia

- [Przykład INI](../../config/dc24h.ini.example) domyślnie używa loopback ADC 127.0.0.1:1511; ADCS zakomentowany. Profil TLS-only wymaga listen = none i jawnego adcs_listen; brak automatycznej instalacji/aktywacji.
- [ADCS/TLS](ADCS_TLS.md): jawne pliki certyfikatu i pasującego klucza, TLS 1.2/1.3, kontrola zgodności certyfikatu z kluczem przed bind; bez uzyskiwania certyfikatów, ACME, hot-reload i odnowienia. Odnowienie wymaga kontrolowanej walidacji i restartu.
- [Etap I](PUBLIC_STAGE_I_NCDC.md): zaufany publiczny CA i dokładny DNS SAN; opcjonalny zweryfikowany KEYP ncdc to osobny tryb, nie równoczesne potwierdzenie CA + hostname.
- [Przykład jednostki systemd](https://github.com/adrianf87/dc24h.eu-twilight/blob/cfd979d4a9f14b158dfc2f35f270ab2d6e2a055e/config/dc24h-twilight.service.example) zawiera Conflicts=dc24h.service i marker OWNER. Etap II testował izolowane jednostki i rollback, nie aktywację rzeczywistego huba.
- MariaDB, prywatne API/Unix socket, Node/Vite, kontroler utrzymania i WebAdmin pozostają prywatne. HTTPS przeglądarki nie jest ADC/ADCS; klient DC wymaga adcs://server-747585786.dc24h.eu:<approved-port>.

## 3. Inwentaryzacja hosta i dostawcy tylko do odczytu

Historyczne polecenia wyłącznie na zatwierdzonym VPS Debian 13 server-747585786, ręcznie; nie jest to runner Actions ani procedura wdrożenia. Surowe wyniki prywatne, publikować ograniczone podsumowania. Nie wyprowadzać publicznego IP z trasy wychodzącej.

~~~sh
cat /etc/os-release
ip -4 -brief address show
ip -4 route show
ip -4 route get 1.1.1.1
sudo -n systemctl is-active dc24h.service || true
sudo -n systemctl is-active dc24h-twilight.service || true
sudo -n ss -lntp
sudo -n nft list ruleset
~~~


Sprawdzić 62.171.156.32 na interfejsie; w przeciwnym razie wymagane potwierdzone przez OWNER mapowanie NAT/przekierowania u dostawcy. Osobno polityka przychodząca dostawcy; lokalna zapora nie dowodzi dostępności z Internetu. Przed próbą nie może działać nieznana usługa dc24h.

Plan najmniejszych uprawnień: jeden port TCP ADCS, ograniczone zarządzanie SSH z zatwierdzonych źródeł, domyślna odmowa pozostałych portów. Zakaz publicznej MariaDB 3306, prywatnych API, Node/Vite, remote.html i kontrolera usług. Nie zmieniać nftables/iptables/ufw, zapory dostawcy, NAT ani SSH bez zatwierdzonego planu zachowującego SSH i dokładny port.

## 4. DNS, certyfikat i odnowienie

Przed uzyskaniem publicznego certyfikatu zweryfikować kontrolę strefy server-747585786.dc24h.eu, zatwierdzić rekord A, host i port; odnotować wyniki wielu niezależnych rekursywnych resolverów, TTL, strefę autorytatywną i czas zmiany. DNS ma wskazywać zatwierdzony dostępny cel, nie tylko adres wychodzący.

~~~sh
stage3_fqdn='server-747585786.dc24h.eu'
dig +short A "$stage3_fqdn"
~~~


Polecenie nie dowodzi własności DNS ani nie upoważnia do zmian. Zweryfikować dokładny SAN, wystawcę, ważność, łańcuch i dopasowanie klucza bez ujawniania materiału prywatnego. Klucze poza Git i artefaktami, dostęp tylko dla usługi. Zaplanować alarm wygaśnięcia certyfikatu, walidację odnowionego materiału, bezpieczny restart, rollback do ostatniej znanej poprawnej pary i niezależnie uwierzytelnioną rotację KEYP. Prywatny CA lub self-signed nie wystarcza do publicznego odbioru.

Po osobno zatwierdzonej aktywacji historyczny przykład niezależnego sprawdzenia TLS z innej sieci, z jawnym SNI i weryfikacją nazwy hosta:

~~~sh
# Only after the exact hostname, port and public activation are approved:
openssl s_client -connect "$stage3_fqdn:1512" -servername "$stage3_fqdn" \
  -verify_hostname "$stage3_fqdn" -verify_return_error -brief </dev/null
~~~


TCP 1512 był zatwierdzonym kandydatem; nasłuch dopiero po spełnieniu bramek DNS/TLS/routing/zapora. Sam handshake nie dowodzi logowania ADC ani funkcji huba.

## 5. Kandydat konfiguracji tylko ADCS — do przeglądu, NIE STOSOWAĆ

Po zatwierdzeniu FQDN, tożsamości CA, trasy i portu przygotować prywatny INI na podstawie [istniejącego przykładu](../../config/dc24h.ini.example) i użyć --check-config przed osobno zatwierdzonym startem.

~~~ini
[network]
listen = none
# Replace the following example with the specific approved bind interface and port.
# adcs_listen = 127.0.0.1:1512

[tls]
# Supply actual private service-readable files, never commit keys/cert contents.
# certificate = /etc/dc24h/tls/fullchain.pem
# private_key = /etc/dc24h/tls/privkey.pem

[database]
enabled = off

[authentication]
enabled = off
~~~


Fragment celowo niekompletny i nieuruchamialny. Wybrać bind po sprawdzeniu topologii, nie podstawiać bezrefleksyjnie 0.0.0.0; nie otwierać ADC bez TLS jako fallback. Uwierzytelnianie i migracja danych wymagają osobnych decyzji.

## 6. Historyczna matryca zewnętrzna — wyłącznie po osobnej zgodzie

Autoryzowana niezależna sieć i przypięty SHA, zakres ograniczony do własnego IP i zatwierdzonych portów, z kryteriami zatrzymania. Nie jest to lista odbioru etapu III.

| Przypadek | Oczekiwany wynik |
| --- | --- |
| Rekord A, ścieżka bezpośrednia/NAT i port ADCS | Dostępność tylko w zatwierdzonym zakresie |
| Zaufany łańcuch CA, SAN, ważność i SNI | PASS w kliencie weryfikującym hostname |
| Obcy/niezaufany CA, niepoprawny/brak SAN, certyfikat wygasły lub jeszcze nieważny | REJECT w trybie CA+SAN |
| Prawidłowy uwierzytelniony KEYP ncdc | PASS w trybie KEYP, nie CA+SAN |
| Błędny/stary KEYP lub niezatwierdzona wymiana | REJECT |
| ADC bez TLS i niepowiązane porty | NOT EXPOSED |
| Logowanie ncdc ADCS, dwóch klientów, SCH/DRES, czat, CTM/RCM, limity i negatywne dane wejściowe | PASS z ograniczonymi zanonimizowanymi dowodami |
| Odnowienie, rotacja pin i rollback | Procedura OWNER, dowody syntetyczne/staging; bez celowego restartu VPS/usługi |
| Ograniczony skan ekspozycji | Tylko zatwierdzone porty |
| MariaDB, lokalne API, Node/Vite, WebAdmin, utrzymanie | Brak publicznej dostępności |

Nigdy nie wyłączać walidacji TLS ani nie degradować do adc://. KEYP nie dowodzi hostname. Zapisać wersję klienta i tryb zaufania.

## 7. Dowody i osobne bramki OWNER

Raport: dokładny SHA i wersja binarium, niezależnie zweryfikowane mapowanie FQDN server-747585786.dc24h.eu i 62.171.156.32 na publicznym VPS huba, port zatwierdzony przez OWNER, dowód kontroli DNS i topologii publicznego IP, SAN/wystawca/wygaśnięcie/publiczny fingerprint (nigdy klucz prywatny), decyzje zapór, obserwacje przed/po, źródło zewnętrzne, matryca testów z wynikami negatywnymi, zanonimizowane logi, rollback i sumy artefaktów. Nierozwiązana awaria: FAIL / NO-GO.

Historyczny stan LOCAL PREFLIGHT PASS / PUBLIC ACTIVATION PENDING: [preflight #1](https://github.com/adrianf87/dc24h.eu-twilight/actions/runs/45852400469) na ad4bec0 dał LOCAL_PREREQUISITES_CLEAR. 26.11.2026 OWNER zgłosił dopuszczenie TCP 1512 przez dostawcę i brak lokalnej zapory, co oznaczało potencjalną dostępność internetową wszystkich nasłuchujących portów; raport OWNER nie jest niezależnym skanem ani dowodem niedostępności usług prywatnych. Ówczesny plan wymagał osobno przejrzanego, scalonego i ręcznie uruchomionego workflow aktywacji oraz niezależnej weryfikacji; bez zgody na WebAdmin i migrację prywatnego stanu. Ten opis pierwotnych warunków nie przywraca wycofanych bramek.

Historyczny raport przedwdrożeniowy opisywał konieczność weryfikacji operatora na osobnym źródle sieciowym, z przypiętym commitem i zapisanymi granicami testu. Raport OWNER o stanie dostawcy i zapory hosta należy klasyfikować jako deklarację operatora, a nie niezależny dowód pełnej izolacji pozostałych usług. W obecnym zakresie Etapu III nie wolno wykonywać dodatkowych testów wycofanych decyzją z 27 listopada 2026 r. Wcześniejsza wartość LOCAL_PREREQUISITES_CLEAR nie jest równoznaczna z formalną akceptacją etapu ani ze zgodą na merge.

## 8. Eksploatacja po wycofaniu runnera VPS

Aktualny [raport kwalifikacji](PUBLIC_STAGE_III_QUALIFICATION.md). [Opcjonalne utrzymanie systemd](PUBLIC_STAGE_III_SYSTEMD.md) i [wymiana/rollback certyfikatu](PUBLIC_STAGE_III_CERTIFICATE.md) tylko dla osobno zatwierdzonych prac. Celowe restarty wyłączone decyzją OWNER 26.11.2026.

Propozycję .github/workflows/debian13-stage3-adcs-activation.yml, uprzywilejowany preflight i automatyczny rollback usunięto. GitHub-hosted Ubuntu nie instaluje, nie restartuje i nie odtwarza usługi Debian; może jedynie niezależnie sprawdzać publiczny endpoint w osobno autoryzowanym zakresie, poza wycofanymi testami Etapu III. Usunięcie plików/workflow nie zatrzymuje działającego huba.

Przed przyszłą operacją systemd, odnowieniem certyfikatu, restore lub rollbackiem wymagana osobna ręczna procedura, sprawdzone SSH i dobra kopia. Nie kopiować prywatnych kluczy do Actions ani nie przywracać zdalnego sudo przez SSH dla CI. Pierwotne jednostki i ścieżki są historycznym dowodem, nie zgodą na reaktywację workflow. Operacje hosta pozostają NOT TESTED do niezależnej weryfikacji na VPS.

[Oryginał EN/US](../us/PUBLIC_STAGE_III_ADCS.md).
