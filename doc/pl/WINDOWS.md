# Windows Server 2022 i 2025 x64

Build 92 wprowadza eksperymentalny profil Windows. Hub współdzieli z Linuksem kod C++20 odpowiedzialny za logowanie ADC, Tiger/192, konta, czat, wyszukiwanie, transfery, bany, limity, migracje SQL i zasady TLS. W Windows połączenia obsługują Winsock i IOCP. OpenSSL wymienia dane przez bufory BIO, dzięki czemu zachowujemy pełną szerokość 64-bitowego uchwytu gniazda. Linux nadal używa epoll.

Profil Windows obsługuje konsolę, usługę SCM oraz lokalny odczyt stanu i dostępności huba w WebAdminie. Administracja Stage IV, zdalny panel, automatyczne odnawianie certyfikatów, narzędzia kopii zapasowych Linuksa i dotychczasowy instalator pozostają dostępne na Linuksie. Każda platforma ma osobny inwentarz instalacyjny. Dopuszczenie produkcyjne wymaga kwalifikacji na obu obrazach Windows Server.

## Kompilacja jednej rewizji

Użyj Node.js 24 oraz PowerShella od wersji 7.4. W głównym katalogu repozytorium zbuduj panel React i TypeScript oraz lokalny adapter.

```powershell
npm --prefix webadmin ci --no-audit --no-fund
npm --prefix webadmin run build
npm --prefix webadmin run build:windows
```

W aktualnej powłoce MSYS2 UCRT64 wykonaj poniższe polecenia. Każdy kompilator powinien mieć osobny katalog kompilacji. [Workflow Windows](../../.github/workflows/windows.yml) sprawdza dodatkowo dwa przenośne testy C++20 z `cmake/portable` przy użyciu MSVC.

```sh
pacman -S --needed mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,libgcrypt,libutf8proc,openssl,libmariadbclient,nlohmann-json}
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-win --parallel 4
ctest --test-dir build-win --output-on-failure --no-tests=error
./build-win/dc24h.exe --version
./build-win/dc24h.exe
```

Konsola domyślnie nasłuchuje ADC na `127.0.0.1:1511`. Zatrzymaj ją przez Ctrl+C. Osobny wariant z `-DDC24H_ENABLE_DATABASE=OFF` odrzuca konfigurację bazy. W PowerShellu przygotuj pakiet tej samej rewizji. W razie potrzeby dostosuj katalog MSYS2.

```powershell
./packaging/windows/package.ps1 -Build build-win -Runtime C:\msys64\ucrt64\bin -Destination build-package
./build-package/install.ps1 -VerifyOnly
```

## Instalacja i aktualizacja

Użyj zaufanego archiwum ZIP z wybranego commitu. Inwentarz SHA-256 wykrywa zmiany wewnątrz pakietu. Przed uruchomieniem skryptu jako administrator sprawdź pochodzenie archiwum. Rozpakuj je do nowego katalogu i uruchom w nim `./install.ps1` w PowerShellu z uprawnieniami administratora. Instalator zakłada usługę `dc24h` na koncie `NT SERVICE\dc24h`, uruchamia ją i sprawdza wersję przez prywatny potok.

- W `%ProgramFiles%\dc24h` znajdują się EXE, biblioteki DLL, WebAdmin, katalog SQL, tłumaczenia i [profil](../../packaging/windows/profile.json).
- W `%ProgramData%\dc24h` znajdują się `dc24h.json`, `api.token` i inwentarz instalacji. Pliki prywatne muszą znajdować się na lokalnym dysku, bez dowiązań i punktów ponownej analizy. Dostęp powinny mieć wyłącznie SYSTEM, Administratorzy i usługa. Nowy plik z sekretem powinien dziedziczyć ACL z tego katalogu. Jako administrator ustaw właściciela przez `icacls.exe <plik> /setowner *S-1-5-32-544`.
- Z uprawnionego konta uruchom `node "$env:ProgramFiles\dc24h\webadmin\windows-local.mjs"` i otwórz `http://127.0.0.1:5173/`. Po zmianie `api_token_file` w konfiguracji huba przed uruchomieniem panelu ustaw `DC24H_API_TOKEN_FILE` na bezwzględną ścieżkę do tego samego tokenu. Inni lokalni użytkownicy mogą odczytać dane tego adaptera HTTP. Używaj zaufanego hosta. Natywny most uwierzytelnia rozmówcę i sprawdza odpowiedź. Token pozostaje poza katalogiem WWW i przeglądarką.

Przed aktualizacją wykonaj kopię danych i plików prywatnych. Zamknij panel lokalny, rozpakuj nowy pakiet i uruchom jego instalator. Build 93 przyjmuje zainstalowany Build 92 lub Build 93 z tymi samymi poziomami migracji. Instalator weryfikuje oba inwentarze, czeka na zakończenie procesu usługi, wymienia katalogi i sprawdza stan nowego huba przez skonfigurowany token. Po pomyślnej kontroli przywraca poprzedni stan usługi. Przy błędzie startu lub kontroli stanu przywraca poprzedni katalog i wznawia wcześniej działającą usługę. Zgodna aktualizacja zachowuje SQL, sekrety, ACL i konfigurację operatora. Aktualizacja między platformami i automatyczna zmiana schematu są poza zakresem tego profilu.

Instalator blokuje równoległą instalację lub aktualizację `dc24h`. Po nieoczekiwanym przerwaniu procesu sprawdź stan usługi, katalogi programu i inwentarz, zanim wznowisz pracę. Każda poprawiona rewizja Build 93 wymaga od nowa wygenerowanego ZIP i inwentarza wraz z EXE, DLL i adapterem `windows-local.mjs`. Poziomy migracji pozostają 14 dla huba i 11 dla WebAdmina.

## Konfiguracja

Dla konsoli użyj `--config PLIK`. Usługa korzysta początkowo z [dc24h.example.json](../../packaging/windows/dc24h.example.json). Ścieżki względne odnoszą się do katalogu pliku JSON. Po zmianach wykonaj `Restart-Service dc24h`.

- W `address` podaj adres IPv4 albo IPv6. Ustaw `adc_port` na zero, jeśli dopuszczasz tylko TLS. Dla ADCS ustaw odrębny dodatni `adcs_port`, `certificate` ze ścieżką do łańcucha serwera PEM i `private_key` ze ścieżką do chronionego klucza PEM. Pozostaw co najmniej jeden port. Domyślny limit negocjacji TLS to 10 sekund.
- W konsoli można pominąć `api_token_file`. Usługa wymaga wygenerowanego tokenu o długości 64 cyfr szesnastkowych do kontroli stanu. Sprawdź odczyt przez `dc24h.exe --status ŚCIEŻKA_DO_TOKENU`.
- Aby włączyć lokalną MariaDB, dodaj obiekt `database` z polami `name`, `user`, `port` i `password_file`. Użyj serwera z TLS, np. sprawdzonej wersji MariaDB 11.4.14. Dla nowej pustej bazy zatrzymaj hub i wykonaj `dc24h.exe --config PLIK --migrate` z uprawnieniami do migracji. Zwykły start wymaga spójnego schematu huba 14. Migracja WebAdmina 11 pozostaje oznaczeniem zgodności Stage IV. Odczyt stanu w Windows działa bez bazy Stage IV.
- Dla kont zarejestrowanych dodaj `account_key_file` do `database` i włącz ADCS. Podaj chroniony klucz odpowiadający istniejącym poświadczeniom, zapisany jako 64 małe cyfry szesnastkowe. Wątek SQL odświeża konta i bany. Błąd odczytu kont zawiesza uprawnienia zalogowanych kont do ponownej weryfikacji.
