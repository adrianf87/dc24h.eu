# Bezpieczeństwo bazy danych — alpha-0.9.8

W Build 88 natywna kopia jawnie używa poziomu izolacji repeatable read i sprawdza, czy tabele katalogu korzystają z InnoDB. Przywracanie blokuje puste tabele docelowe do zatwierdzenia transakcji. Obsługiwane wersje archiwów opisano poniżej.

Obsługa awarii MariaDB i kopia zapasowa. Gałąź powstaje z main `2a2737b`. Nazwa gałęzi to `alpha-0.9.8`.

Hub już trzyma jedną sesję bazy na skonfigurowanym gnieździe Unix albo transporcie TCP, wycofuje ją po utracie potwierdzenia i łączy ponownie tylko na żądanie właściciela. Ten etap dodaje jedną jawną kopię. To nie jest harmonogram, replika ani klucz INI.

## Migawka

`--backup-database PLIK` korzysta z istniejących ustawień, wykonuje ping i pobiera blokadę doradczą migracji. Baza musi mieć czysty schemat w wersji 15. Polecenie wykonuje `START TRANSACTION WITH CONSISTENT SNAPSHOT`, sprawdza i odczytuje kolumny katalogu, a następnie wycofuje migawkę.

W systemie Linux polecenie tworzy w katalogu docelowym plik tymczasowy z jednym dowiązaniem i uprawnieniami `0600`. Po zapisaniu archiwum na dysku i zamknięciu migawki polecenie atomowo publikuje plik pod wskazaną ścieżką i synchronizuje katalog. Istniejąca ścieżka, w tym dowiązanie symboliczne, blokuje publikację. Awaria procesu przed publikacją może pozostawić prywatny plik tymczasowy `.dc24h-backup-*`.

Jeśli system plików nie obsługuje atomowej zmiany nazwy z ochroną przed zastąpieniem, polecenie próbuje opublikować plik przez dowiązanie twarde, a następnie usuwa nazwę tymczasową. Awaria lub błąd usunięcia tej nazwy może pozostawić dwie nazwy tego samego archiwum. Polecenie zgłasza błąd usunięcia, synchronizuje katalog i przed zakończeniem ponawia usunięcie nazwy tymczasowej. Weryfikacja wymaga jednego dowiązania. Jeśli synchronizacja katalogu po publikacji się nie powiedzie, polecenie zgłasza błąd i zachowuje kompletne archiwum pod wskazaną ścieżką.

Plik zawiera wiersze tabel, w tym weryfikatory haseł i zapieczętowane sekrety ADC. Nie zawiera hasła MariaDB, ścieżki gniazda ani tekstu błędu serwera. Traktuj ten plik jak plik hasła. Standardowe wyjście podaje tylko `Zapisano kopię bazy danych, bajty=` i długość.

Każda tabela ma limit 4096 wierszy. Plik ma limit 32 MiB. Komórka ma limit 65536 bajtów. Większa baza jest odrzucana i plik nie zostaje. Kopia nie łączy się ponownie i nie powtarza SQL.

## Przywracanie

`--restore-database PLIK` odczytuje prywatny plik i sprawdza końcówkę przed zapisem. Baza docelowa musi mieć czysty schemat w wersji 15, a historia migracji dla archiwizowanej wersji musi zgadzać się z plikiem. Przywracanie sprawdza wymagane kolumny i blokuje każdą pustą tabelę aplikacji przed wstawieniem wierszy.

Przywracanie wstawia wiersze w jednej transakcji z izolacją repeatable read i wiązanymi parametrami. Utracone potwierdzenie zatwierdzenia pozostaje `outcome_unknown`. Polecenie kończy się wtedy kodem 3 i prosi operatora o sprawdzenie bazy przed ponowieniem. Wyjście z zakresu wycofuje przywracanie, które nie doszło do zatwierdzenia.

## Bez zmian

Nie ma harmonogramu kopii, kopii poza hostem ani repliki. Uprawnienia katalogu danych MariaDB zostają przy operatorze. To nie zamyka zagrożenia szczątkowego T14. Schemat v9 pozostaje bez zmian. Nie dodano licznika statusu, strony WebAdmin, klucza INI ani ustawienia Apache. Start nadal nie migruje. `Require local` zostaje.

`database.process` sprawdza czystą migawkę, tryb tylko dla właściciela, odmowę dowiązania symbolicznego, istniejącej ścieżki, pliku czytelnego dla grupy i uszkodzonej końcówki, podróż binarną poświadczenia oraz odmowę, gdy schemat nie jest bieżący albo baza jest wyłączona.

## RC.2 Build 86

Natywne polecenie kopii wymaga czystego schematu v15 i obejmuje obie tabele audytu oraz nowe tabele moderacji. Przywracanie wczytuje natywne archiwa ze schematów v9–v15 do pustych tabel aplikacji w v15 po sprawdzeniu rejestru migracji. Wpisy kicków z archiwów v12–v13 trafiają przy przywracaniu do `dc24h_live_kick_audit`. Instalator offline korzysta z pełnego zrzutu SQL na potrzeby wycofania aktualizacji. [Aktualizacja offline](SERVER_UPGRADE.md)

## Weryfikacja archiwum offline

`dc24h --verify-database-backup PLIK` sprawdza uprawnienia do pliku, końcówkę SHA-256, strukturę archiwum i historię migracji względem wbudowanego katalogu. Po pomyślnym sprawdzeniu podaje wersję schematu z historii migracji, rozmiar pliku i liczbę wierszy aplikacji. Próba odtworzenia w jednorazowej bazie v15 sprawdza także schemat i ograniczenia bazy docelowej.
