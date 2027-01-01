# ADC Authentication — alpha-0.7.8

Build 27 oznacza użytkownika zgodnie z rolą potwierdzoną przy logowaniu hasłem. Konta Registered i VIP otrzymują `CT2` oraz kłódkę na początku wyświetlanego opisu. Moderatorzy i operatorzy otrzymują `CT6`, administratorzy `CT14`, a Ownerzy `CT22`. DC++ pokazuje klucz kontom z flagą operatora. Uprawnienia wynikają z zaufanej roli sesji. [Protokół ADC](https://dc-protocols.github.io/ADC.html) · [Ikony DC++](https://dcplusplus.sourceforge.io/webhelp/faq_different_icons.html)

**Build 24 (zmiana bieżąca):** dla każdego połączenia ADC i ADCS (również gościa i przy wyłączonym uwierzytelnianiu kont) hub sprawdza CID = Base32(Tiger-192(zdekodowany PID)) w pierwszym BINF przed sprawdzeniem kolizji nicku/CID, dopuszczeniem gościa lub wyzwaniem GPA/PAS. Niezgodna para powoduje ISTA 227, IQUI i rozłączenie. Poprawna para nie uwierzytelnia konta: zarejestrowany nick wymaga poprawnego hasła niezależnie od CID. CID jest używany tylko w bieżącym połączeniu (w tym w kontroli duplikatów i jawnych banów), bez zapisu podczas logowania i bez odczytu CID z tabeli powiązań przy uwierzytelnianiu. PID nie jest publikowany ani zapisywany. Nazwa konta (lub historyczny przypisany nick), poprawne hasło ADC i aktywny status decydują o dostępie. Nowe poświadczenia można przygotować bez wpisu w tabeli tożsamości; dotychczasowe wpisy i szyfrogramy pozostają zgodne, bez automatycznego kasowania danych. Limit katalogu obejmuje wszystkie konta, również wyłączone. Zarezerwowany nick bez poświadczenia ADC nie daje dostępu jako gość. Nowe poświadczenia bez mapowania wymagają ADCS; dotychczasowa polityka TLS pozostaje dla starszych poświadczeń. Jawne bany CID i historyczne procedury administracyjne pozostają odrębne od logowania. Poniższe opisy wiązania CID są historyczne.

**alpha-0.9.6 Bezpieczeństwo konta:** [Hasła, GPA/PAS i ochrona sekretów](ACCOUNT_SECURITY.md) wymaga przy zapisie hasła ADC różnego bajt w bajt i odszyfrowuje to hasło dopiero po akceptacji konta. Notatki historyczne poniżej zachowują pierwotny zakres. Schemat v9 pozostaje bez zmian. T02 i T03 zostają otwarte.

**alpha-0.8.5 Ban Core:** [Trwałe blokady wejścia kont/CID/IP](BAN_CORE.md) dodają jawny schemat v8, dodawanie/cofanie z hasłem, egzekwowanie ze startu i wygaśnięcie. Admin Core ma dziesięć poleceń; users.ban/blocks.manage działają. Zastępuje wcześniejsze opisy v7/planowanych banów.

**alpha-0.8.1 Permissions:** [model siedmiu ról i uprawnień](PERMISSIONS.md) dodaje nazwane klucze, jawne rangi, ograniczone delegacje VIP, kick gości i transakcyjne zmiany roli. Jawna migracja v7 rozszerza role kont bez zmiany wcześniejszego SQL. Mute, bany, audyt i zapis konfiguracji mają definicje polityki; ich silniki pozostają planowane. Globalne limity obowiązują też Ownera.

**alpha-0.7.15 Configuration:** [startowe ustawienia bazy i logowania](DATABASE_AUTH_CONFIGURATION.md) dodają wspólne dziedziczenie timeoutów, zakresy także przy wyłączonym logowaniu, bezpieczny podgląd --show-configuration i stronę Konfiguracja EN/PL tylko do odczytu. Migawki nie zawierają poświadczeń ani prywatnych ścieżek; zmiany wymagają sprawdzenia i restartu. CI sprawdza cztery logiczne CPU na runner i używa nproc bez stałego limitu workerów. Nie czekamy na zdalne CI.

**alpha-0.7.12 Anti-Bruteforce:** [wspólne limity prób logowania](ANTI_BRUTEFORCE.md) dodają ograniczone pamięciowo budżety globalne/IP/konta, automatyczne odnawianie i ogólną odmowę dla ADC/ADCS oraz reconnect. Sukces nie zwraca prób; każda rola podlega limitom. Stan pozostaje w pamięci i nie zmienia kont w bazie.

**alpha-0.7.11 Account Management:** [zaufana zmiana hasła, wyłączenie i reset](ACCOUNT_MANAGEMENT.md) łączą atomowy zapis konta/haseł ze świeżym potwierdzeniem, rewizją i usunięciem danych ADC. Wykonuj przy zatrzymanym hubie, następnie jawnie zapisz ADC/aktywuj konto według potrzeby i uruchom hub ponownie. Bez przeładowania na żywo, nowej migracji SQL i publicznego API zarządzania.

**alpha-0.7.10 Roles:** [sprawdzone role kont](ROLES.md) są teraz przypisane do gotowych sesji, nadają uprawnienia Search/Transfers i pozwalają personelowi unieważniać sesje niższych ról. Limity globalne i jawne blokady połączeń nadal obowiązują. Zmiany roli w bazie wymagają restartu; bez nowej migracji SQL i publicznego API administracji.

**alpha-0.7.9 Auth Sessions:** [sesje kont związane z połączeniem](AUTH_SESSIONS.md) dodają atomowe powiązanie przy gotowości, zaufane odczyty według konta i unieważnianie połączenia. Zamykanie natychmiast usuwa uwierzytelnienie. Bez nowej migracji SQL, automatycznych ról i sesji przeglądarkowych. CI korzysta z [runnerów GitHub](GITHUB_CI.md) bez czekania na wynik.

Logowanie kont przez GPA/PAS działa w istniejącym reactorze TCP/TLS. Branch powstał z main `a20abc38e731e9cb94b3fbf73aa080e2ccaf273d`; scalenie wymaga osobnej dyspozycji. Tożsamości nieobecne w katalogu kont nadal mogą logować się jako goście.

## Oddzielne hasło i klucz

Dotychczasowy weryfikator hasła konta scrypt zachowuje format i koszt. [Protokół ADC GPA/PAS](https://dc-protocols.github.io/ADC.html) wymaga oryginalnych bajtów hasła do obliczenia Tiger(hasło || wyzwanie); sam weryfikator scrypt nie wystarcza. Zgodnie z wybraną przez użytkownika opcją osobne hasło ADC jest więc szyfrowane w MariaDB, w nowej tabeli schematu v6 `dc24h_account_adc_credentials`. Zalecane jest inne hasło niż hasło konta.

Zapis zawiera `DC24HADC1` (9 bajtów), losowy nonce 12 bajtów, szyfrogram AES-256-GCM i tag 16 bajtów. Dane uwierzytelniane wiążą wersję, ID konta i czas utworzenia. Modyfikacja zapisu, przeniesienie do innego konta lub niewłaściwy klucz powodują odmowę. Polityka hasła odpowiada Registration: co najmniej 15 skalarów Unicode, maksymalnie 1024 bajty UTF-8, bez C0/DEL; spacje, wielkość liter i postać Unicode pozostają dokładne.

Klucz 32 bajtów utwórz jako użytkownik usługi, w prywatnym katalogu przygotowanym przez administratora:

```sh
umask 077
openssl rand -hex 32 > /etc/dc24h/adc.key
chmod 600 /etc/dc24h/adc.key
```

Plik zawiera dokładnie 64 małe cyfry szesnastkowe i opcjonalnie końcowy znak nowej linii. Musi być zwykłym plikiem z jednym dowiązaniem, należeć do efektywnego UID procesu, bez dostępu grupy/innych i bez końcowego dowiązania symbolicznego. Przechowuj go poza bazą i repozytorium, z osobną kopią zapasową. Nie może wskazywać pliku konfiguracji, hasła SQL, tokenu API ani plików TLS; log/API także nie mogą go nadpisać. Utrata klucza uniemożliwia użycie istniejących haseł ADC; dostęp do bazy i klucza umożliwia odszyfrowanie. Automatyczna rotacja, odzyskiwanie i reset nie są zaimplementowane. Własne bufory hasła/klucza/wyzwania są wymazywane; bufory wywołującego, biblioteki, zrzuty systemowe i kopie zapasowe są poza tą gwarancją.

## Przygotowanie i konfiguracja

1. Jawnie wykonaj `dc24h --config /etc/dc24h/dc24h.ini --migrate-database` z uprawnieniami migracji. SQL 1–5 pozostaje bez zmian; v6 dodaje wyłącznie tabelę szyfrowanych haseł ADC. Start huba nie migruje bazy automatycznie.
2. Utwórz i aktywuj konto. Wcześniejsze powiązanie może wskazywać inny nick ADC. Dla kont bez powiązania użyj nazwy konta i ADCS.
3. Ustaw hasło ADC opisanym niżej poleceniem lokalnym albo przez zaufane API C++ `AdcCredentialService`. Usługa sprawdza hasło konta i wymagania hasła ADC, a następnie zapisuje nowe poświadczenie w jednej transakcji. Aby wymienić poświadczenie, zmień lub zresetuj hasło konta, a potem ustaw nowe hasło ADC. [Zarządzanie kontami](ACCOUNT_MANAGEMENT.md)
4. Włącz poniższą konfigurację i uruchom hub ponownie. Schemat musi być aktualny i czysty. Ograniczony katalog startowy sprawdza szyfrogramy przed otwarciem portów; błędna baza, klucz lub zapis zatrzymują start z błędem bez danych poufnych. `--check-config` sprawdza plik klucza i TLS bez połączenia z MariaDB, więc nie potwierdza zgodności szyfrogramów. Polecenia statusu/migracji nie wczytują sekretów kont.

```ini
[authentication]
enabled = on
key_file = /etc/dc24h/adc.key
max_accounts = 1024
require_tls = on
```

Skonfiguruj również MariaDB i nasłuch ADCS z certyfikatami. Uwierzytelnianie jest domyślnie wyłączone i wymaga wskazania pliku klucza. Ścieżka względna jest liczona od katalogu INI. `max_accounts` przyjmuje 1–4096 i obejmuje wszystkie konta, również wyłączone i oczekujące na ustawienie hasła ADC. Przekroczenie limitu powoduje niedostępność katalogu. Hub odczytuje metadane migracji, konta, powiązania i poświadczenia ADC. Do ustawienia hasła służy oddzielne zaufane połączenie SQL z uprawnieniami weryfikacji i zapisu. [Konfiguracja](CONFIGURATION.md)

## Zmiany kont w Build 88

Hub pobiera spójną listę kont z MariaDB mniej więcej co sekundę. Zapisana zmiana rangi aktualizuje uprawnienia sesji, listę online w WebAdminie i flagę ADC `CT`. Hub rozłącza sesję, jeśli użytkownik nie mieści się w limicie sesji nowej rangi lub nie spełnia jej limitów rozmiaru udostępnianych plików. Zmiana rangi lub poświadczenia w trakcie logowania wymaga ponownego połączenia. Wyłączenie konta, usunięcie lub wymiana hasła ADC oraz zmiana przypisanego nicka unieważniają powiązane sesje. Zarejestrowanie nicka rozłącza gościa, który już go używa.

Po błędzie odczytu hub zawiesza dostęp zarejestrowanych kont do czasu poprawnego odczytu. Znane nicki pozostają zastrzeżone. Hub zapisuje zdarzenia `account_refresh_unavailable` i `account_refresh_recovered`. Uwierzytelnione API stanu podaje wynik ostatniej próby w `database.account_refresh`. Odczyt banów działa niezależnie.

Po utworzeniu i aktywacji zwykłego konta lub zmianie jego hasła ustaw oddzielne hasło ADC lokalnym poleceniem. Konfiguracja serwisowa wskazuje bazę huba i zaufane konto SQL z uprawnieniami do zapisania poświadczenia.

```sh
dc24h-owner --config /etc/dc24h/owner-maintenance.ini --hub-enroll-account NAZWA \
  --adc-key-file /etc/dc24h/adc.key --password-file account.password \
  --adc-password-file adc.password
```

Użyj prywatnych plików haseł i dotychczasowego klucza ADC. Hasło konta potwierdza ustawienie hasła ADC. Klient używa osobnego hasła ADC po następnym odświeżeniu. Hub korzysta z nazwy konta lub z przypisanego wcześniej nicka ADC. Owner i Pinger mają osobne polecenia. [Operatorzy](OPERATORS.md) · [Pinger](HUB_COMMANDS.md#konta-pinger)

## Protokół i dostęp

Po SUP/SID i walidacji BINF dokładna para nick/CID aktywnego konta otrzymuje IGPA z 24 losowymi bajtami w kanonicznym base32 bez paddingu. Dopiero po wysłaniu końcowego LF przyjmowana jest jedna odpowiedź HPAS: base32(Tiger-192(bajty UTF-8 hasła || zdekodowane wyzwanie)). Porównanie używa CRYPTO_memcmp. Każde połączenie dostaje nowe wyzwanie, a próba zużywa je niezależnie od wyniku. Przedwczesny, błędny, niekanoniczny lub powtórzony PAS jest odrzucany. Całkowicie nieznane nick i CID pozostają gościem. Jeśli jedno jest zastrzeżone, błędna para, wyłączone konto lub brak hasła ADC powodują odmowę bez przejścia na gościa i publikacji na liście użytkowników.

Domyślnie konta wymagają ADCS. `require_tls=off` to jawna decyzja administratora dla izolowanych testów ADC: przechwycona odpowiedź szybkiego Tiger umożliwia zgadywanie hasła offline. Dopiero poprawny PAS dopuszcza sesję konta. Poprawny PAS poprzedza publikację na liście użytkowników. Istniejąca bariera końcowego LF własnego BINF nadal poprzedza gotowość, czat, wyszukiwanie i transfery; powitanie jest kolejkowane po własnym BINF. Zaufany accessor LoginHub ujawnia ID konta dopiero po gotowości. Role nie są automatycznie nadawane, a czas ostatniego logowania nie jest zmieniany. Konto nie może zmienić nicka/CID na inne niż powiązane, a gość nie może przyjąć zastrzeżonej tożsamości. Odmowa jest ogólna: `ISTA 223 Authentication failed`. Obowiązują istniejące limity wyjścia i czasu. Logi nie zawierają haseł, treści GPA/PAS ani szyfrogramów.

## Weryfikacja

`adc.authentication` sprawdza niezależne wektory Tiger/base32, kolejność wysyłania, błędny/powtórzony PAS, awarie kryptografii/alokacji, wymazywanie i dopuszczenie sesji. `accounts.adc_authentication.process` używa prywatnej MariaDB, rzeczywistych AES-GCM/scrypt, użytkownika SQL bez dostępu do scrypt, testów modyfikacji szyfrogramu/błędnego klucza/duplikatów oraz prawdziwego TCP/TLS i ncdc po ADC/ADCS. ncdc sprawdza odmowę błędnego hasła, reconnect z nowym wyzwaniem, poprawne logowanie, powitanie i czat. Migracje sprawdzają zachowanie danych v5→v6 i odmowę brudnej historii. Zachowano testy gości. Nie czekamy na zakończenie zdalnego przebiegu.
