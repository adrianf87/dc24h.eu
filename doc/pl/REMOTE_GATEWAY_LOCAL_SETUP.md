# Lokalna instalacja zdalnego WebAdmina

[Wróć do przewodnika](REMOTE_GATEWAY.md)

## Instalacja opcjonalna (bez automatycznego uruchamiania)

1. W katalogu webadmin/ wykonaj npm ci oraz npm run build (Node.js
   zgodny z webadmin/README.md). Wynik zawiera oddzielny remote.html.
2. Ustaw prywatne zmienne serwerowe DC24H_API_SOCKET i
   DC24H_API_TOKEN_FILE dla istniejącego API C++. Użytkownik bramy
   musi mieć dostęp do gniazda i pliku tokenu. Nie umieszczaj tych
   danych w katalogu WWW, nagłówkach przeglądarki, Vite ani Git.
3. Zarejestruj numeryczne ID każdego uprawnionego konta **poza bramą**.
   Wygeneruj odrębny, losowy sekret Base32 o długości co najmniej 32 znaków,
   np. w prywatnym terminalu wykonaj `openssl rand -hex 20 | xxd -r -p | base32 -w0`.
   Dodaj ten sam sekret do zaufanej aplikacji TOTP. Utwórz katalog
   `/var/lib/dc24h-remote` o właścicielu `dc24h-maintenance` i trybie 0700.
   W `mfa.json` (ten sam właściciel, tryb 0600) zapisz **schemat**:

   ```json
   {"schema":1,"accounts":{"7":"ZASTAP_PRYWATNYM_SEKRETEM_BASE32"}}
   ```

   Przykładowy tekst to tylko symbol zastępczy — nie zadziała jako sekret.
   Ustaw bezwzględne ścieżki `DC24H_REMOTE_MFA_FILE` oraz
   `DC24H_REMOTE_MFA_REPLAY_FILE` w prywatnym katalogu. Podczas pierwszej
   instalacji utwórz pliki powtórek TOTP, audytu, passkey i limitów prób offline
   przed uruchomieniem bramy. [Inicjalizacja stanu prywatnego](BETA_0.5_STAGE_II.md)

   Chroń te pliki i kopie zapasowe. Po zmianie rejestru kont zrestartuj bramę. **Nie
   zeruj ani nie przywracaj starej wersji dziennika** przy tym samym
   sekrecie. Po osiągnięciu limitu 1 MiB brama odmówi logowania;
   bezpieczna kompakcja offline musi zachować największy wykorzystany
   krok każdego konta. Zadbaj o synchronizację czasu systemowego.
4. Ustaw `DC24H_REMOTE_ORIGIN=https://localhost:8443`. W kopii źródeł uruchom
   `npm run remote:local` w `webadmin/`. W instalacji Stage IV użyj pakietu bramy
   i wzoru jednostki z `/opt/dc24h/config` do ręcznej konfiguracji. Proces
   nasłuchuje na `127.0.0.1`, domyślnie na porcie `4182`. [Aktualizacja do Build 88](SERVER_UPGRADE.md)
5. Skonfiguruj **lokalny** certyfikat HTTPS i osobny vhost z pliku
   config/apache2-webadmin-remote.conf.example. Potrzebne są moduły
   ssl, headers, proxy i proxy_http. Sprawdź zgodność Origin oraz
   konfigurację Apache przed uruchomieniem.
6. Na tym samym komputerze otwórz https://localhost:8443/remote.html,
   zaloguj się numerycznym ID, hasłem i kodem TOTP aktywnego administratora albo
   Ownera. Dostępne są języki EN/PL. Wylogowanie unieważnia sesję.

Nie wystawiaj portu przez publiczny interfejs lub tunel jako obejście
błędu połączenia. Błędna konfiguracja HTTPS lub utrata lokalnego API
powinna skutkować odmową dostępu.

## Testy i ryzyka

Testy Node sprawdzają dowód hasła i role, w beta-0.2.3 również różne ID,
cofnięcie grantu/roli, awarie DB/API, wyścigi odczytów i limity prób
(deterministycznie bez otwierania gniazd sieciowych). Sprawdzają też CSRF, wygaśnięcie sesji,
błędne metody, kodowane ścieżki, długości i nagłówki oraz brak odczytu API
przy odmowie. Playwright sprawdza EN/PL,
logowanie, wylogowanie i stany błędów. Test integracyjny Apache
uruchamia tymczasowy lokalny serwer HTTPS oraz weryfikuje listę tras,
ukrycie plików i nagłówków poświadczeń. CTest sprawdza też
konfigurację i niezmienioną listę migracji.

Pozostałe ryzyka: lokalne procesy z dostępem do gniazda lub tokenu,
przejęcie serwera albo przeglądarki, kradzież hasła oraz zarządzanie
lokalnym zaufaniem TLS. Aktualna brama zachowuje lokalne limity logowania po
restarcie i obsługuje hasło z TOTP lub z zarejestrowanym kluczem passkey. Brama
działa wyłącznie na interfejsie loopback. Build 88 używa migracji huba 14 i WebAdmina 11.
