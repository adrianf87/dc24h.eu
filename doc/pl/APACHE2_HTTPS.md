# Statyczny podgląd WebAdmin przez Apache2 HTTPS

[Przykład HTTPS](../../config/apache2-webadmin-https.conf.example), wprowadzony w alpha-0.1.11 i utwardzony w RC.2 Build 58, serwuje produkcyjne zasoby WebAdmin w trybie podglądu statycznego. Zawiera konfigurowalne przekierowanie HTTP→HTTPS, TLS 1.2/1.3, osobne listy szyfrów, ścieżki certyfikatu i nagłówki ochronne. Osobny adapter API na loopbackie opisuje [instrukcja odwrotnego proxy HTTPS](APACHE2_PROXY.md).

## Pliki i wymagania

- `config/apache2-webadmin-https.conf.example` konfiguruje HTTP na porcie 80 i HTTPS na porcie 443 z przykładową domeną `dc24h.eu`.
- `config/apache2-webadmin.conf.example` serwuje osobny podgląd HTTP na adresie loopback, na porcie 8080.

Instalator Stage IV dostarcza oba szablony podglądu statycznego do `/opt/dc24h/config` podczas instalacji i aktualizacji.
- `webadmin/dist/` zawiera produkcyjne zasoby. Zbuduj je narzędziami Node/npm opisanymi w [WEBADMIN.md](WEBADMIN.md).
- Użyj Apache 2.4.42 lub nowszego, OpenSSL 1.1.1 lub nowszego oraz modułów ssl, headers, alias, dir, mime, authz_core i authz_host.

W Debianie i Ubuntu nasłuchy definiuje `ports.conf`. Przed włączeniem witryny sprawdź faktyczne adresy i porty. W dedykowanej instancji Apache ustaw nasłuch i host wirtualny HTTPS na `127.0.0.1:443` i opcjonalnie `[::1]:443`. Gdy istniejący nasłuch obsługuje inne witryny, użyj odrębnego adresu lub portu.

Ustaw `DocumentRoot` i `Directory` na zainstalowany katalog WebAdmin. Domyślna ścieżka to `/usr/local/share/dc24h/webadmin`. Procesy robocze Apache powinny mieć prawo odczytu, a instalator lub operator prawo zapisu. Trzymaj certyfikaty, konfigurację, tokeny, logi i inne pliki operacyjne poza tym katalogiem.

## Budowanie i instalacja

```sh
npm --prefix webadmin ci
npm --prefix webadmin run build
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release -DDC24H_INSTALL_WEBADMIN=ON
cmake --build build-release --parallel 2
sudo cmake --install build-release --prefix /usr/local
```

Zbuduj frontend z tego samego czystego checkoutu Git, z którego instalujesz. CMake sprawdza manifest i przełącza cały katalog atomowo. Apache widzi nowy katalog zasobów, a poprzednią zawartość instalator zachowuje w prywatnym katalogu obok. Opcjonalny komponent `WebAdmin` obejmuje oba przykłady konfiguracji. Domyślna instalacja C++ również umieszcza szablon HTTPS w `etc/dc24h`.

## Dostosowanie i włączenie w Debianie lub Ubuntu

Ustaw w obu wpisach `ServerName` oraz w stałym celu przekierowania nazwę objętą certyfikatem. Stałe przekierowanie 301 zachowuje ścieżkę i zapytanie również wtedy, gdy klient poda inny nagłówek Host. Na czas prób użyj `Redirect temp`, aby odpowiedź 302 nie została zapisana jako trwałe przekierowanie.

Wstaw właściwe ścieżki w `SSLCertificateFile` i `SSLCertificateKeyFile`. Domyślnie są to `/etc/dc24h/webadmin-tls/fullchain.pem` i `/etc/dc24h/webadmin-tls/privkey.pem`. Umieść najpierw certyfikat serwera, a następnie certyfikaty pośrednie. Certyfikat musi obejmować wybraną nazwę. Trzymaj klucz poza katalogiem witryny i Gitem, z trybem 0600 dla użytkownika uruchamiającego Apache.

```sh
sudo a2enmod ssl headers alias
sudo install -m 0644 /usr/local/etc/dc24h/apache2-webadmin-https.conf.example \
  /etc/apache2/sites-available/dc24h-webadmin-https.conf
sudoedit /etc/apache2/sites-available/dc24h-webadmin-https.conf
```

Przed włączeniem witryny sprawdź ważność certyfikatu i porównaj oba skróty kluczy publicznych.

```sh
openssl x509 -in /etc/dc24h/webadmin-tls/fullchain.pem -noout -subject -issuer -dates -checkend 0
openssl x509 -in /etc/dc24h/webadmin-tls/fullchain.pem -pubkey -noout |
  openssl pkey -pubin -outform DER | openssl dgst -sha256
sudo openssl pkey -in /etc/dc24h/webadmin-tls/privkey.pem -pubout -outform DER |
  openssl dgst -sha256
sudo a2ensite dc24h-webadmin-https
sudo apache2ctl configtest && sudo systemctl reload apache2
```

Po instalacji lub odnowieniu potwierdź nazwę i pełny łańcuch certyfikatów serwowany przez wybrany host wirtualny. Dla zaufanego CA i przykładowej domeny użyj `curl --resolve dc24h.eu:443:127.0.0.1 https://dc24h.eu/`.

## Dostęp i odpowiedzi

Witryna HTTPS wymaga, aby zarówno adres klienta, jak i adres źródłowy połączenia TCP należały do loopbacku IPv4 lub IPv6. `AuthMerging And` łączy wymaganie dla całej przestrzeni URL z istniejącymi regułami autoryzacji. Witryna serwuje `preview.html`, ikonę oraz pliki CSS i JS bezpośrednio w `/assets/` i sprawdza, czy każdy URL wskazuje odpowiadający mu plik w katalogu witryny. `Options None` wyłącza odziedziczone indeksowanie, podążanie za symlinkami i inne opcje katalogu. Ścieżki API, pozostałe punkty wejścia aplikacji, ukryte pliki i typowe rozszerzenia sekretów otrzymują 403.

Korzystaj z bezpośredniego dostępu przez loopback. Tunel lub publiczny serwer proxy łączący się z loopbacku może ukryć źródłowy adres zdalnego użytkownika i przedstawić go jako lokalny. Unikaj takiego przekazywania ruchu i sprawdź globalne mapowania Apache oraz wybór hosta wirtualnego na współdzielonym nasłuchu. Zobacz [autoryzację Apache według hosta](https://httpd.apache.org/docs/2.4/mod/mod_authz_host.html#reqlocal) i [reguły łączenia sekcji konfiguracji](https://httpd.apache.org/docs/2.4/sections.html#merging).

TLS 1.2 używa ECDHE i szyfrów AEAD, a TLS 1.3 ma osobną listę AEAD. Kompresja TLS i bilety sesji są wyłączone. CSP ogranicza skrypty i style do tego samego źródła oraz blokuje formularze i osadzanie w ramkach. Permissions-Policy wyłącza dostęp do kamery, mikrofonu, geolokalizacji, płatności i USB. Odpowiedzi HTTPS, także błędy, otrzymują HSTS z `max-age=300`. Zobacz [Apache mod_ssl](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html).

## Automatyczna weryfikacja

```sh
cmake -S . -B build -DBUILD_TESTING=ON -DDC24H_REQUIRE_APACHE_TESTS=ON
ctest --test-dir build -R '^apache2\.https$' --no-tests=error --output-on-failure
npm --prefix webadmin run test:static-preview
```

CMake rejestruje test HTTPS, gdy dostępne są Apache, jego moduły i OpenSSL. CI wymaga tych zależności oraz testów obu rodzin adresów. Testy protokołu korzystają z odrębnych nasłuchów loopback i tymczasowych certyfikatów. Sprawdzają blokady globalnych aliasów i symlinków, odmowę dla adresu źródłowego spoza loopbacku, dostęp przez IPv6, ponowienie startu po kolizji portu, szyfry TLS 1.2/1.3 z RSA i ECDSA oraz obsługę ważności certyfikatu, łańcucha, nazwy i klucza.

Uruchom test przeglądarkowy po `npm ci`, `npm run build` i `npx playwright install chromium` w katalogu `webadmin`. Test instaluje zweryfikowane zasoby produkcyjne w tymczasowym prefiksie i sprawdza je w Chromium przez Apache HTTPS. Weryfikuje odpowiedzi dla JS i CSS, renderowanie i nawigację React, odpowiedź 403 z API, nagłówki ochronne i konsolę przeglądarki.
