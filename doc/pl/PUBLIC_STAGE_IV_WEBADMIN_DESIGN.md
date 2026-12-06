# Etap IV — zatwierdzony przez OWNER projekt publicznego WebAdmin (P0)

**Status: IMPLEMENTACJA WDROŻONA / PUBLICZNY PILOT DZIAŁAJĄCY WEDŁUG OWNER / KOŃCOWY ODBIÓR BEZPIECZEŃSTWA OCZEKUJE.**

OWNER wybrał HTTPS dostępne z Internetu na istniejącym hoście VPS, port 7278. W [Issue #10](https://github.com/adrianf87/dc24h.eu-twilight/issues/10) 27.11.2026 zgłosił udane zewnętrzne logowanie Administratora hasłem i ośmiocyfrowym kodem e-mail, dostarczenie wiadomości, dostęp do dashboardu i zmianę hasła. Jest to dowód operatora, **nie** niezależna weryfikacja, formalne `OWNER STAGE IV ACCEPTANCE`, `OWNER MERGE GO` lub ogólna zgoda produkcyjna/wydaniowa. Implementacja pozostaje w historycznym [Draft PR #27](https://github.com/adrianf87/dc24h.eu-twilight/pull/27). Dokument nie upoważnia do dalszych zmian hosta, zapory, DNS, nasłuchu, certyfikatu lub stanu produkcyjnego. Bieżące kroki instalacji i odzyskania: [runbook osobnej usługi](STAGE_IV_DEDICATED_SERVICE.md).

## Stała tożsamość wdrożenia

| Cel | Zatwierdzona wartość |
| --- | --- |
| Publiczny hub ADCS dla gości | `adcs://server-747585786.dc24h.eu:1512` |
| WebAdmin (publiczny pilot według OWNER) | `https://server-747585786.dc24h.eu:7278` |
| IPv4 istniejącego VPS Debian 13 | `62.171.156.32` |
| Dokładny Origin przeglądarki/API | `https://server-747585786.dc24h.eu:7278` |
| Uwierzytelnianie | OWNER i administratorzy: hasło **i 8-cyfrowy kod e-mail** |
| Stały nadawca | `admin@dc24h.eu` przez lokalne `msmtp -t` |
| Odbiorca | Zweryfikowany e-mail związany z kontem w prywatnej MariaDB etapu IV; formularz logowania nie wybiera skrzynki |
| Decyzja | Jawne `OWNER WEBADMIN PUBLIC ACTIVATION GO` oraz oddzielne decyzje o odbiorze etapu IV, scaleniu i wydaniu |

Nie używać wycofanego hosta ani nie tworzyć nazwy admin.*. Nie zmieniać TCP 1512, nie włączać plaintext ADC TCP 1511 i nie wystawiać wewnętrznych API C++, MariaDB, endpointów utrzymania ani portów deweloperskich.

Origin musi zawierać HTTPS, nazwę hosta i port 7278. Odrzucać inny port, Origin z literalnym IP i niezaufane przekazane Host. OWNER zastąpił wcześniejszą decyzję o passkey: publiczne logowanie wymaga hasła konta C++ i kodu wysłanego na zweryfikowany wcześniej adres tego konta. Prywatny pilot passkey na localhost pozostaje bez zmian.

## Prywatny gateway nie jest publiczną implementacją

[REMOTE_GATEWAY.md](REMOTE_GATEWAY.md) opisuje deweloperski pilot read-only HTTPS na loopback: vhost Apache na 127.0.0.1:8443, gateway Node na 127.0.0.1:4182 jawnie odrzucający konfigurację publiczną. Nie usuwać tych zabezpieczeń, nie przekazywać /remote.html do Internetu ani nie zastępować localhost nazwą publiczną. Etap IV ma dedykowany punkt wejścia i granicę tras/metod; niezależny przegląd zewnętrzny pozostaje warunkiem odbioru.

Wdrożona separacja (działanie według OWNER, niezweryfikowane niezależnie):

1. Dedykowany vhost TLS Apache na zewnętrznym TCP 7278 z dokładnymi kontrolami SNI, HTTP Host, trasy, metody, body i nagłówków. Wszystkie niewymienione trasy, metody, ścieżki i warianty query fail closed. Nie dziedziczyć szerokich proxy /admin-api, /remote ani /api.
2. Nowy gateway celowy na prywatnym loopback, osiągalny tylko przez ten vhost. Uprzywilejowane tokeny C++, granty, surowy audyt, poświadczenia i ścieżki gniazd prywatnego API nie trafiają do przeglądarki.
3. Prywatne API C++ pozostaje na Unix socket, autoryzacja backendu przy każdej operacji. Przeglądarka/Apache nie mogą sfabrykować uprawnień OWNER/admin nagłówkami. Odseparować istniejący hub gości od stanu administratorów.
4. Publiczne zasoby przeglądarki oraz dozwolone operacje uwierzytelniania/sesji/statusu są odrębne od zapisywalnego lokalnego WebAdmina. Dodatkowe operacje zarządzania wyłącznie po jawnych kontrolach backendu, audycie i testach negatywnych.

## Kontrakt uwierzytelniania, sesji i odzyskiwania

- OWNER i Administrator są odrębnymi podmiotami z minimalnymi uprawnieniami. Publiczny dostęp gości nie jest uwierzytelnianiem administratora. Przed pierwszym publicznym testem zdefiniować bootstrap i ograniczone granty.
- Aktualna decyzja OWNER: hasło i jednorazowy kod e-mail obowiązkowe dla każdego publicznego logowania, bez passkey. Dedykowany bootstrap tworzy początkowego Administratora z natywnymi weryfikatorami haseł C++. Pierwsze udane hasło i OTP weryfikują przypisaną skrzynkę i aktywują konto; każde następne logowanie wymaga nowego kodu. E-mail z prywatnego rekordu, nigdy z POST logowania lub publicznego profilu ADC. Rejestracja publiczna tworzy tylko registered po weryfikacji zgłoszonej skrzynki, bez praw admina. Osiem cyfr, ochrona HMAC, jednokrotne użycie, ważność pięć minut, maksymalnie pięć błędnych prób; nadawca admin@dc24h.eu przez msmtp ze stałymi argumentami, bez powłoki. Przed uprzywilejowanym dostępem ponownie sprawdzić autorytet C++, rolę, status i revision poświadczeń. Błąd poczty, bazy, audytu lub limitera musi zakończyć się odmową. Nie ma sesji uprzywilejowanej tylko na podstawie hasła lub samego kodu.
- Kompromis: OTP e-mail jest mniej odporny na phishing niż passkey i może nie być niezależnym czynnikiem posiadania, gdy skrzynka używa tego samego hasła lub nie ma własnego MFA. OWNER zlecił zmianę; przed aktywacją zweryfikować silne zabezpieczenia skrzynki.
- Krótkotrwałe nieprzezroczyste sesje po stronie serwera, bezpieczne wylogowanie, timeout bezczynności i bezwzględny, rotacja, limit równoległych sesji, bieżące kontrole roli/unieważnienia i jawne step-up dla wrażliwych operacji.
- Cookies: Secure, HttpOnly, host-only, SameSite=Strict; osobno dokładny Origin, token CSRF i Sec-Fetch-Site. Cookies NIE są izolowane według portu: cookie z :7278 może trafić do HTTPS tego samego hosta na innych portach. Nie traktować portu jako granicy sesji. Audyt wszystkich usług HTTP hosta pod kątem przekazywania, akceptacji, logowania i kolizji cookies; dedykowana nazwa sesji, powiązanie origin/authority na serwerze, ścisłe usuwanie nagłówków. Odmowa aktywacji bez wiarygodnej granicy.
- Nadanie roli administratora, zmiana skrzynki i odzyskiwanie pozostają poza publicznym formularzem: offline, po zgodzie OWNER, z kontrolą tożsamości i unieważnieniem sesji. Publiczna rejestracja tworzy tylko zweryfikowane registered, bez ról OWNER/admin. Nie umieszczać kodów, haseł SMTP ani prywatnych rekordów w Git/CI.
- Ogólne komunikaty błędów logowania, ograniczone rate limits, blokada/odzyskiwanie konta, brak sekretów w logach, ochrona przed session fixation, audyt zmian grantów.

## TLS i operacje hosta

- Zaufany publiczny certyfikat Let's Encrypt z SAN zatwierdzonego hosta i ważnym pełnym łańcuchem także na porcie 7278.
- Klucz prywatny wyłącznie na hoście z minimalnymi uprawnieniami, nigdy w Git, artefaktach lub bundle przeglądarki. Ponowne użycie certyfikatu hosta wymaga przejrzanej dystrybucji/reload i rollbacku.
- OWNER zgłosił publiczny nasłuch Apache HTTPS na 7278; przed odbiorem niezależnie sprawdzić certyfikat/łańcuch, SNI/Host/Origin, odmowy tras/nagłówków, ingress i rollback. Dokument nie zmienia zapory, certyfikatu, DNS, systemd ani nasłuchu.
- Nie przywracać self-hosted runnera. CI/integracja wyłącznie GitHub-hosted Ubuntu 22.04, 24.04, 26.04, bez SSH CI i zdalnego sudo na VPS.
- Odnowienie Let's Encrypt i hub etapu III bez zmian. Osobno zapisać decyzję aktywacji publicznego WebAdmina; zgłoszone działanie nie stanowi końcowego odbioru bezpieczeństwa.

## Obowiązkowe dowody odbioru i testów negatywnych

Przed OWNER STAGE IV ACCEPTANCE i OWNER MERGE GO niezależnie przejrzeć rzeczywisty host i zachować zanonimizowane dowody CI dla dokładnego SHA:

1. TLS 7278: SNI/Host/Origin, odmowy złego hosta/portu/schematu, SAN/łańcucha, braku/wygasłego certyfikatu i plaintext.
2. Ścisła allowlista tras/metod i framing body, traversal/encoding bypass, odmowa /admin-api, gniazd prywatnych, MariaDB, service-control i ścieżek developerskich na brzegu i niezależnie w gatewayu.
3. Pozytywny dostęp OWNER/admin; negatywne testy gościa, role bypass, konta odwołanego, błędnie związanej skrzynki, starej sesji i uprawnień między kontami.
4. Prawidłowe/błędne/wygasłe/powtórzone kody e-mail, zła/brakująca skrzynka, błąd msmtp, wstrzyknięcie nagłówków mail, blokada po pięciu próbach, rate limits, niezweryfikowany/zmieniony adres i awarie odzyskiwania.
5. Cookies pomiędzy portami tego samego hosta, CSRF, spoofing Host/proxy, CORS, session fixation, logout, równoległe żądania i rate limiting.
6. Autoryzacja i audyt backendu przy każdym dozwoleniu i odmowie; awaria zależności daje bezpieczny błąd bez przechowywanych w cache wrażliwych danych.
7. Testy Apache, integracyjne i Playwright, build i CTest, bez sekretów w raportach; izolowana próba zatrzymania/rollbacku.

Gateway został zaimplementowany, a ówczesne hosted Ubuntu CI na testowanym SHA przeszło, lecz nie dowodzi izolacji TLS/cookies na rzeczywistym hoście, kompletności negatywnych ścieżek, odzyskiwania ani rollbacku. Odbiór i merge oczekują; nie zakłócać publicznego huba ADCS etapu III.

## Normy i źródła

- [Oficjalny podręcznik msmtp](https://marlam.de/msmtp/msmtp.html): -t odczytuje odbiorców z nagłówków MIME.
- [OWASP Email Verification](https://cheatsheetseries.owasp.org/cheatsheets/Email_Validation_and_Verification_Cheat_Sheet.html) i [Multifactor Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html): zweryfikowane skrzynki, krótkotrwałe kody, phishing i niezależność.
- [RFC 6454](https://www.rfc-editor.org/rfc/rfc6454.html): Origin schemat/host/port.
- [RFC 6265](https://www.rfc-editor.org/rfc/rfc6265.html): brak izolacji cookies wg portu.
- [OWASP Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).

[Oryginał EN/US](../us/PUBLIC_STAGE_IV_WEBADMIN_DESIGN.md).
