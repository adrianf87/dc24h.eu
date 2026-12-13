# Beta 0.7.5–0.7.8 — Etap II: WebAuthn, MFA i sesje

Zakres: Etap II zadania [#238](https://github.com/adrianf87/dc24h.eu-high-starter/issues/238), wspólna gałąź `beta-0.7.x-stage-full` i jeden roboczy PR #239. Kod przygotowany w poprzednim planie podlega w tym etapie kontroli i dodatkowym testom. Nie jest to zgoda na instalację produkcyjną ani na połączenie z chronioną gałęzią `main`.

## Zasady dla operatora

1. Logowanie WebAdmin nadal wymaga hasła zweryfikowanego przez C++ oraz TOTP **albo** zarejestrowanego passkey. Sam passkey bez hasła nie nadaje uprawnień.
2. Przed dodaniem lub zmianą passkey zaloguj się ponownie: operacja wymaga świeżej sesji (maksymalnie 60 sekund). Sprawdź właściwy adres HTTPS i RP ID; nie akceptuj innej domeny lub certyfikatu.
3. Unieważnienie passkey kończy wszystkie aktywne sesje tego konta. Działający drugi klucz można wykorzystać dopiero do nowego logowania z hasłem. Zmiana nazwy i rejestracja klucza obracają cookie sesji i CSRF; rejestracja dodatkowo unieważnia starsze sesje aktora, a revoke zwiększa epokę sesji i pozostaje trwałe po restarcie Node.
4. Rotację TOTP wykonuj jedynie w zatwierdzonym trybie offline po zatrzymaniu zapisujących procesów. Zweryfikuj znajomość starego i nowego składnika bez zapisywania wartości kodów w dowodach, a przed uruchomieniem usług sprawdź prawidłowość pliku `replay.jsonl`. Stare kody i wcześniejsze kroki czasu muszą pozostać odrzucone.
5. Kopia/odtworzenie musi zawierać zgodny eksport MariaDB v11 i pięć prywatnych plików: `mfa.json`, `replay.jsonl`, `audit.jsonl`, `passkeys.json`, `rate-limits.json`. Nie inicjalizuj pustych plików w celu pominięcia błędu odtworzenia. Nie wykonuj odtworzenia na działających usługach.
6. Hasła, kody TOTP, cookies, klucze prywatne, dane kont i nieoczyszczone logi nie mogą trafić do GitHub Issues, PR ani artefaktów CI. Testy używają syntetycznych kont i izolowanych usług.

Nie wprowadza się dostępu bezhasłowego, tokenu usługi w przeglądarce, publicznego listenera, zapisu hub-control, akceptacji Etapów III–V ani publikacji wydania. RP ID/Origin HTTPS są jawnie konfigurowane; nagłówki Host/proxy nie mogą ich wybrać. Prywatny klucz passkey pozostaje w authenticatorze, nigdy w MariaDB ani magazynie Node.

## Kontrakty patchy i źródła wykonywalnych dowodów

| Patch | Źródła i zachowanie | Granica negatywna |
| --- | --- | --- |
| beta-0.7.5 | `webadmin/tests/beta07-webauthn-restore.spec.ts`: rzeczywiste wirtualne authenticatory Chromium i przywrócony katalog; `tests/beta06_authenticated_api_process_tests.cpp`: osobno rzeczywisty Chromium przez Apache HTTPS, Node, autorytet C++ oraz zgodny stopped-writer restore MariaDB v11 i pięciu magazynów | Odmowa wrong Origin/RP ID/challenge, replay asercji, odwołanego urządzenia i cookie sprzed restore; wymagany raport rzeczywistego hosted restore, nie wniosek z testu samego weryfikatora |
| beta-0.7.6 | `remote-passkeys.test.ts`, `remote-webauthn.test.ts`, `remote-passkey-gateway.test.ts` i dwa urządzenia Chromium: niezależne klucze, trwałe liczniki, flagi backupu, nazwy, własność konta, revoke i unieważnienie sesji | Backup eligibility nie może zmienić się po rejestracji w żadnym kierunku; obcy user handle nie przekracza granicy aktora; revoke jednego kończy wszystkie sesje aktora, zachowuje pozostały klucz i niepowiązane konta |
| beta-0.7.7 | `remote-mfa.test.ts`: wymiana TOTP z dowodem starego i nowego czynnika, zużyte kroki, stopped-writer snapshot/restore, przerwanie i cofnięcie czasu; `remote-rate-limit-store.test.ts`: trwałość budżetów po restarcie | Uszkodzony/częściowy replay, stary TOTP, ponowne użycie, utrata audytu/limitów i cofnięcie zegara fail closed, bez cichego resetu historii |
| beta-0.7.8 | `remote-gateway-auth.test.ts`, `remote-passkey-gateway.test.ts`, `remote-gateway.spec.ts`: równoległe sesje/karty, jednorazowy CSRF, rotacja cookies, późne odpowiedzi, revoke grant i logout w toku | Stare cookie/CSRF, późny grant lub opóźniona odpowiedź nie mogą odtworzyć dostępu ani nadpisać nowszej uwierzytelnionej sesji |

## Co sprawdzają testy

- **0.7.5:** rzeczywista ceremonia Chromium z wirtualnym uwierzytelniaczem, odtworzenie zgodnego stanu i odmowa błędnego Origin/RP ID, starej sesji, replay oraz unieważnionego klucza.
- **0.7.6:** dwa klucze, osobne konta, liczniki podpisów i niezmienna kwalifikacja backupu, zmiana nazwy, unieważnianie oraz zakończenie równoległych sesji konta.
- **0.7.7:** cofnięcie zegara, częściowy zapis, rotacja TOTP, zachowanie historii replay, audytu i limitów prób po restarcie.
- **0.7.8:** współbieżne logowania i karty, niezależne CSRF, stare odpowiedzi HTTP, wylogowanie i cofnięcie przyznanych przez C++ uprawnień.

CI obejmuje wyłącznie GitHub-hosted Ubuntu 22.04/24.04/26.04. Zgodnie z instrukcją OWNER po uruchomieniu CI **kończymy działanie bez czekania na wyniki**. Stan `CI pending` nie jest potwierdzeniem zaliczenia etapu. PR pozostaje szkicem; bez osobnej zgody nie wykonujemy merge ani wdrożenia.

## Weryfikacja i status akceptacji

Uruchomić typecheck/build frontendu, wszystkie testy Node unit/security i obowiązkowe Playwright. Na jednym final-head GitHub-hosted Ubuntu 22.04/24.04/26.04 wymagane C++ Debug/Release, WebAdmin/browser, CodeQL, sanitizery i disposable VM recovery. Raport VM `beta06-restored-login.json` ma dowodzić rzeczywistego logowania przeglądarkowego i revoke po zgodnym restore; zintegrowana bramka chaos odrzuca brak, błędny head lub fałszywy dowód. Po push odnotować dokładny SHA i dostępne URL runów, zakończyć bez odpytywania. Pending oznacza implementation delivered / CI unverified, nie odbiór. Dopiero późniejsza jawnie autoryzowana kontrola kompletu zielonych mandatory results pozwala oznaczyć jednostkę jako zaakceptowaną.

## Ograniczenia

Lokalne testy deterministycznych ścieżek bezpieczeństwa i plików nie zastępują pełnego systemowego C++/MariaDB/Apache/Chromium na hosted Ubuntu. Wirtualny authenticator nie certyfikuje fizycznego passkey, jego backup/sync, kont klientów, publicznej ekspozycji ani produkcyjnego restore/RPO/RTO. Dowody Etapu I są niezależne; dokument nie nadaje mu wstecznej akceptacji.

[Oryginał EN/US](../us/BETA_0.7_STAGE_II.md).
