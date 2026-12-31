# Statystyki czatu WebAdmin — alpha-0.4.12

Gałąź utworzono bezpośrednio z main `be34e21e3ebad17b3f75cd5277a3dd6023c043d2` po Chat Logging. Etap korzysta z istniejących pól `/api/v1/status.chat`. Działanie serwera, definicje liczników, protokół i schemat API zachowują zakres opisany w [Chat Logging](CHAT_LOGGING.md).

## Widok operatora

Otwórz **Czat** w nawigacji monitoringu, wybierz **Zobacz wszystkie statystyki czatu** na Przeglądzie lub przejdź bezpośrednio do `#chat`. Odświeżenie strony oraz wstecz/dalej zachowują nawigację fragmentem URL. Wspólny wybór języka przełącza etykiety/opisy US i PL; liczby korzystają z `en-US` lub `pl-PL`. Menu mobilne zamyka się po nawigacji i pozwala przewijać zawartość na niskich ekranach.

Widok pokazuje dziewięć wartości bezpośrednio z walidowanej migawki API:

| Sekcja | Etykieta | Pole API | Znaczenie |
| --- | --- | --- | --- |
| Próby wysłania wiadomości | Odebrane próby | `received` | Kwalifikujące się odkodowane próby publicznego/bezpośredniego/zwrotnego MSG klienta przyjęte do obsługi czatu |
| Próby wysłania wiadomości | Czat publiczny | `public_dispatches` | Publiczne wywołania dispatch zakończone raportem, w tym akcje |
| Próby wysłania wiadomości | Czat prywatny | `private_dispatches` | Bezpośrednie/zwrotne wywołania dispatch zakończone raportem, także do siebie |
| Próby wysłania wiadomości | Odrzucony czat | `rejected` | Błędy walidacji/polityki lub brak celu przed poprawnym dispatch |
| Próby wysłania wiadomości | Limity tempa czatu | `flood_limited` | Odmowy Anti-Flood, także bez powiadomienia |
| Próby wysłania wiadomości | Błędy wewnętrzne | `errors` | Próby przerwane przez wewnętrzne błędy przygotowania/dispatch |
| Kolejki odbiorców | Kopie w kolejce | `queued` | Przyjęcia do kolejek wyjściowych odbiorców |
| Kolejki odbiorców | Niedostępni odbiorcy | `unavailable` | Odbiorcy z raportu dispatch, którzy stali się niedostępni przed przyjęciem kopii |
| Kolejki odbiorców | Odrzucone kopie | `refused` | Odmowy kolejek odbiorców, w tym limity pojemności/błędy alokacji |

Opis zakresu wyjaśnia liczenie od startu, zerowanie po restarcie i pomijanie powitań/wiadomości systemowych. Pomijane są też surowe błędy parsera i odmowy transportu/bezpieczeństwa przed obsługą czatu; dokładne granice opisuje [Chat Logging](CHAT_LOGGING.md). Jedna wiadomość może tworzyć wiele kopii dla odbiorców. Przyjęcie do kolejki nie oznacza dostarczenia ani odczytu. Dispatch może nie mieć żadnego przyjętego odbiorcy. Widok pokazuje sumy bez sztucznych wskaźników dostarczenia, tempa/sekundę, procentów i transkrypcji.

Przegląd zachowuje cztery liczniki podsumowania i prowadzi do pełnego widoku. Wspólny komponent Metric utrzymuje dotychczasowy wygląd. Osobna strona rozdziela sześć liczników prób od trzech liczników odbiorców, dopasowuje siatkę do komputerów/tabletów/telefonów i zawija duże wartości bez przepełnienia strony. Rzeczywiste zero jest pokazywane jako `0`; brak danych jako `—`.

## Obowiązujące ustawienia

Oba widoki czatu pokazują limit bajtów po dekodowaniu, stan czatu publicznego i prywatnego, akcji, powitania i MOTD oraz limity Anti-Flood dla połączenia. Wartości pochodzą z tej samej migawki reaktora co liczniki. Gdy w odpowiedzi huba brakuje `chat_configuration`, WebAdmin pokazuje, że ustawienia są niedostępne. [Konfiguracja czatu](CHAT_CONFIGURATION.md)

## Odświeżanie, błędy i eksport

Zarówno lokalny WebAdmin, jak i uwierzytelniony panel Stage IV udostępniają ręczne odświeżanie czatu oraz automatyczne odświeżanie co pięć sekund. Wyłączenie automatycznego odświeżania pozostawia przycisk ręczny. Odświeżanie w tle w Stage IV respektuje limit bezczynności sesji. Każda poprawna migawka zastępuje sumy, także gdy po restarcie są niższe lub wynoszą zero.

Czytnik API z limitem rozmiaru odpowiedzi i funkcja `parseSnapshot` sprawdzają dziewięć liczników. Brakujące lub niepoprawne liczniki oraz nieudane żądania API powodują odrzucenie migawki. Widok pokazuje stan połączenia, zastępuje wartości kreskami i wyłącza eksport do otrzymania poprawnej odpowiedzi. Poprawna migawka z samymi zerami nadal jest dostępna do eksportu. Dla liczb powyżej bezpiecznego zakresu całkowitego JavaScript odpowiadający im zapis dziesiętny w sekcji `dashboard` API zachowuje dokładną wartość do maksimum `uint64`. Eksport zapisuje takie liczby jako ciągi cyfr.

**Eksportuj stan** pobiera znormalizowaną migawkę zawierającą dziewięć liczników `chat`, dostępne ustawienia oraz czas odbioru. Eksport oznacza migawki z wstrzymanego odświeżania i nieaktualne migawki jako historyczne. Parser zachowuje dozwolone pola i odrzuca treści powitań i wiadomości, dane odbiorców oraz tożsamości. Lokalny adapter przechowuje konfigurację gniazda i token API po stronie serwera. [WebAdmin](WEBADMIN.md)

## Weryfikacja i odtworzenie

Weryfikacja lokalna **alpha-0.4.12** z 2026-11-11: wszystkie **90/90 zestawów CTest** przeszły w Debug, w tym rzeczywisty ncdc ADC/ADCS, tymczasowa MariaDB i Apache HTTPS. Przeszły typecheck/budowanie produkcyjne WebAdmin, 4 testy Node, 6 testów Chromium i rzeczywista integracja C++ API → adapter → React. Obejrzano zrzuty desktop/mobile; test nawigacji/eksportu czatu ponownie przeszedł po poprawce przewijania panelu bocznego. Sprawdzono metadane, UTF-8, lokalne linki dokumentacji, przykładowy INI i białe znaki. Wyniki są lokalne; nie powtarzano Release/ASan/UBSan dla tego etapu UI, a zdalne CI, pozostałe przeglądarki/systemy i obciążenie produkcyjne są niezweryfikowane.

Testy przeglądarkowe obejmują dokładne wartości każdego licznika, lokalizację i zawijanie największej bezpiecznej liczby, link z Przeglądu, bezpośredni `#chat`, aktywną nawigację, przeładowanie, zamykanie menu mobilnego, US/PL, odświeżanie, restart do zera, brak/błąd/brakujące dane API, odzyskanie i wybór pól eksportu. Testy parsera/adaptera zachowują walidację każdego pola i izolację sekretów.

Rzeczywista integracja uruchamia C++, loguje dwa klienty ADC, wysyła BMSG/DMSG/EMSG i wywołuje odmowy przez brak celu oraz limit tekstu. Sprawdza niezerowe liczniki przez Unix API → adapter Vite → React, dziewięć wartości na komputerze/telefonie oraz brak prywatnych znaczników i sekretów w API/HTML/logach. Dotychczasowe zestawy CTest ncdc ADC/ADCS nadal sprawdzają rzeczywistego klienta; ten etap UI nie dodaje funkcji protokołu.

```sh
cd webadmin
npm run build
npm test
PLAYWRIGHT_CHROMIUM_EXECUTABLE=/usr/bin/chromium npm run test:e2e
PLAYWRIGHT_CHROMIUM_EXECUTABLE=/usr/bin/chromium npm run test:integration -- ../build-debug/dc24h
```

Pomiń `PLAYWRIGHT_CHROMIUM_EXECUTABLE` przy Chromium zainstalowanym przez Playwright. Wyniki opisują [TESTING.md](TESTING.md) i [CHANGELOG.md](../../CHANGELOG.md). Zdalne CI, pozostałe przeglądarki, pełna macierz systemów i obciążenie produkcyjne wymagają osobnych dowodów.
