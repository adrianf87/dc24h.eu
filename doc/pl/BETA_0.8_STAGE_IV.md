# Beta 0.8.13–0.8.16 — Etap IV: prywatna diagnostyka operatora

Zakres: [Issue #240](https://github.com/adrianf87/dc24h.eu-high-starter/issues/240), gałąź `beta-0.8.x-stage-full`, roboczy PR #241. **OWNER wyraził 24.11.2026 zgodę na Etap IV przed zakończeniem Etapów II i III.** To odstępstwo od kolejności nie oznacza akceptacji etapu, zgody na merge/deployment ani odbioru produkcyjnego. Etapy II/III i Fix Pass 4 zachowują osobne jednostki pracy i bramki integracji.

## 0.8.13 — Świeżość i interpretacja stanu

- Zachowany kontrakt obserwacji C++ beta-0.7: schema=1 i źródłowy czas wall-clock; opóźnienie gatewaya mierzone monotonicznie. Tylko nowy uwierzytelniony odczyt C++ ustala świeżą bazę. Node odrzuca błędną, przyszłą i starszą niż 10 sekund próbkę. Przeglądarka wygasza dane po 45 sekundach łącznego wieku. Starsze API v1 bez znacznika nie deklaruje zweryfikowanej świeżości: stan **Nieznane**.
- Po restarcie bramki aktualna historia przejść jest **nieznana** do pierwszego świeżego odczytu. Zachowane zdarzenia są oznaczone „nie na żywo” i nie potwierdzają tożsamości nowego źródła C++, sprawności huba, stanu odzyskania, aktualnych grantów/usługi ani kompletności dowodowej.
- Gateway buduje tylko allowlisted liczniki i rodzaje zdarzeń po świeżej kontroli grantu C++; nie renderuje surowych liczników odmów sieciowych C++. Historia nie zawiera identyfikatorów osób, kont, adresów IP, haseł, kodów, ciasteczek ani surowych rekordów audytu. Widok pozostaje tylko do odczytu, po lokalnym HTTPS.

## 0.8.14 — Opcjonalna prywatna historia zdarzeń

1. W odizolowanym środowisku testowym przygotuj katalog prywatny należący do użytkownika usługi (`0700`). Przed inicjalizacją zatrzymaj bramkę. Nie nadpisuj istniejącego pliku.
2. Jawnie zainicjuj **nowy** plik historii (testowa komenda z katalogu `webadmin`):

   ```bash
   node --import tsx server/remote-incident-journal.ts --initialize /path/to/private/incidents.json --offline-ack
   ```

3. Dla lokalnej próby ustaw `DC24H_REMOTE_INCIDENT_FILE` na tę samą bezwzględną ścieżkę i uruchom tylko lokalną bramkę. Domyślnie historia trwała jest wyłączona. Utrata albo uszkodzenie jawnie skonfigurowanego pliku uniemożliwia start bramki — nie inicjalizuj go ponownie automatycznie.
4. `remote-incident-journal.ts` jest opcjonalną, oddzielnie inicjalizowaną telemetrią. Limit: **12 zdarzeń, 10 minut, 4 KiB**; wymagana jest prywatna własność, tryb `0600`, kanoniczna ścieżka bezwzględna, brak symlinków przodków i pliku, exclusive init, stałe redagowane enumy, fingerprint treści i wymiana z fsync. Korupcja, zewnętrzne przepisanie, cofnięcie czasu, brak pliku lub niebezpieczne tryby powodują fail closed do unknown. Plik stanowi nieautorytatywną telemetrię i **nie wchodzi** do sześcioskładnikowej kopii MariaDB v11 + pięć stanów uwierzytelnienia.

Odpowiedź uwierzytelniona rozróżnia live `incidents.state` i retained `incidents.retained.state`. Utrata sinku audytu unieważnia widoczną zachowaną historię do osobnego odzyskania przez operatora. Brak trwałego pliku oznacza dotychczasową oś wyłącznie w pamięci. Plik nie jest automatycznie tworzony, przywracany, publikowany jako artefakt ani przesyłany w surowej postaci do przeglądarki.

## 0.8.15 — Audyt 8 MiB — ostrzeganie i bezpieczna archiwizacja

- Po osiągnięciu **75%** limitu 8 MiB dziennik systemowy otrzymuje zbiorczy komunikat `audit_near_capacity` z ograniczeniem powtórek. Nie wysyłamy do WebAdmin surowych rekordów ani identyfikatorów. Przy braku miejsca, uszkodzeniu lub przekroczeniu limitu logowanie i operacje wymagające trwałego audytu są blokowane.
- **OWNER musi przed archiwizacją sprawdzić i zatrzymać usługę zapisującą audyt** (`systemctl stop` w odpowiednim izolowanym środowisku); sama flaga programu tego nie udowadnia. Wykonaj tylko na testowej, prywatnej kopii:

  ```bash
  node --import tsx server/remote-audit-archive.ts --source /path/to/private/audit.jsonl --archive /path/to/private/audit-archive.jsonl --owner-stopped-writer-ack
  ```

- Program odmawia nadpisania archiwum, sprawdza cały łańcuch i zachowuje oryginał bajt po bajcie. **Nie usuwa ani nie zeruje audytu** i nie przywraca miejsca w aktywnym limicie 8 MiB. Dalsza retencja/rotacja wymaga osobnej decyzji właściciela oraz projektu ciągłości łańcucha. Nie publikuj archiwum w Git ani artefaktach CI.

Trwały łańcuch SHA-256 nie rotuje, nie jest przycinany ani resetowany automatycznie. Ostrzeżenie audit_near_capacity jest lokalnym stałym kodem z cooldown, nie licznikiem przeglądarki ani grantem. Narzędzie `remote-audit-archive.ts` wymaga nieistniejącego celu w prywatnym katalogu, waliduje cały łańcuch przed kopiowaniem i porównuje pełne digesty źródła/archiwum po fsync. Łańcuch wykazuje przypadkowe uszkodzenia, nie jest kluczowanym podpisem przeciw napastnikowi. Deterministyczne testy przy zmniejszonym limicie obejmują ostrzeżenie przed limitem, odmowę zapisu dokładnie na granicy, zachowanie bajtów oryginału, korupcję i kolizję archiwum, bez dziesiątek tysięcy fsync produkcyjnego rozmiaru. Nie certyfikują rzeczywistego OS ENOSPC ani produkcyjnego reżimu retencji.

## 0.8.16 — Dostępność i testy

- Ekran EN/PL rozróżnia stan nieznany, bieżące incydenty i zachowaną historię. Klawiatura oraz lokalne potwierdzenie działają bez POST do huba, zmiany ról, start/stop lub uprawnień.
- Testy obejmują restart, cofnięcie zegara, nieprawidłowe pliki, symlinki, uprawnienia, ograniczenia historii, odmowę zapisu audytu, zachowanie łańcucha i prywatność pól. To nie jest certyfikat produkcyjny, test fizycznego passkey ani gwarancja odzyskiwania.
- Pełne CI na dokładnym SHA musi obejmować GitHub-hosted Ubuntu **22.04/24.04/26.04**. Zgodnie z OWNER **zakończyć po uruchomieniu CI i nie czekać na wyniki**. Nie wykonywać merge ani wdrożenia w tym etapie.

Parser odpowiedzi egzekwuje dokładne klucze, ograniczony wiek/liczbę zdarzeń, stałe enumy i brak prywatnych pól actor/IP/credential. Regresje obejmują unknown retained history, obce identyfikatory i niezweryfikowane źródła. Osobne semantyczne nagłówki live/retained i jawne wyjaśnienia unknown. Lokalne potwierdzenie klawiaturą jest tylko stanem przeglądarki, nie potwierdzeniem audytu. Pełne C++/WebAdmin/Chromium/CodeQL/ASan/UBSan/systemd/ADC/ADCS/recovery/package/benchmark wymagane na jednym final SHA, wyłącznie GitHub-hosted Ubuntu 22.04/24.04/26.04, nie Debian/Xeon/prywatne runnery. Pending nie jest odbiorem; nie odhaczać etapu, publikować audytu, zmieniać recovery cohort, wydawać ani wdrażać.

[Oryginał EN/US](../us/BETA_0.8_STAGE_IV.md).
