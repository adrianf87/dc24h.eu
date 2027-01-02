# ADCS / TLS — alpha-0.1.4

**Zarządzane odnawianie:** Wdrożenie Ubuntu pozwala wczytać certyfikat i klucz w działającym hubie przez prywatne API Unix. Nowe połączenia używają zweryfikowanego certyfikatu, a zestawione zachowują swój stan TLS. [Automatyczne odnawianie TLS](TLS_AUTO_RENEWAL.md)

Lokalny WebAdmin pokazuje odcisk certyfikatu liścia używanego do nowych połączeń ADCS. Ustaw `[hublist.identity] address` na publiczny adres `adcs://`, który prezentuje ten certyfikat, żeby panel wyświetlił również link z odciskiem. Odcisk zmienia się po udanym przeładowaniu TLS. Po wymianie certyfikatu zaktualizuj zapisane linki z odciskiem. [ADC-EXT KEYP](https://adc.sourceforge.io/ADC-EXT.html#_keyp_certificate_substitution_protection_in_conjunction_with_adcs) · [Stan API](API_ENDPOINTS.md)

W lokalnej próbie ncdc zalogował się przez link zwrócony przez API przed wymianą certyfikatu i przez nowy link po wymianie. Próba nowego połączenia ze starym linkiem zatrzymała się na komunikacie o zmianie odcisku. Pierwsza sesja pozostała połączona i wysłała wiadomość po przeładowaniu TLS.

**alpha-0.9.5 Bezpieczeństwo TLS:** Hub sprawdza certyfikat liścia przed nasłuchem i ogranicza nasłuch do TLS 1.2 i 1.3 AEAD. Klient nadal sprawdza nazwę i łańcuch zaufania. [Polityka certyfikatu i szyfrów ADCS](TLS_SECURITY.md)

**Uściślenie Etapu I publicznego wdrożenia:** weryfikacja CA/nazwy hosta i jawne przypięcie odcisku SHA-256 certyfikatu w ADC KEYP są różnymi trybami zaufania klienta. W szczególności ncdc ze świadomie zaufanym `?kp=SHA256/...` może zaakceptować certyfikat bez SAN zgodnego z adresem URL; hub nie jest w stanie stwierdzić, czy klient sprawdził nazwę. Zobacz [macierz odbioru Debian 13/ncdc](PUBLIC_STAGE_I_NCDC.md). Publiczne użycie wymaga osobnego zatwierdzenia tożsamości certyfikatu i zasad wdrożenia.

**Etap dostarczony w alpha-0.3.12:** [Limits](LIMITS.md) dodaje konfigurowalne limity sesji/użytkowników wspólne dla ADC/ADCS, ograniczone limitem połączeń. SessionManager transakcyjnie sprawdza pojemność; LoginHub odrzuca pełny rejestr przed przygotowaniem powitania/listy przez ISTA 211 i własne IQUI. Rezerwacje closing liczą się aż do sprzątania. Starsze opisy zachowują zakres historyczny.

**Etap dostarczony w alpha-0.2.10:** [Bezpieczeństwo negocjacji](NEGOTIATION_SECURITY.md) dodaje limity oczekujących sesji, łączne budżety wejścia do gotowości i wspólne limity prób przed INF/Tiger. Opisy historyczne poniżej zachowują pierwotny zakres.

**Etap dostarczony w alpha-0.2.9:** [STA/QUI](ADC_STATUS.md) dodaje walidację semantyki statusów/rozłączeń, kontrolowany routing B/D/E/F, dokładniejsze błędy i ograniczone końcowe ISTA/własne IQUI. Opisy historyczne poniżej zachowują zachowanie pierwotnych wersji.

**Integracja dostarczona w alpha-0.2.8:** [Logowanie gości](ADC_LOGIN.md) podłącza state/SUP/SID/INF/Tiger do rzeczywistego reaktora C++ TCP/TLS, z ograniczonym uporządkowanym wyjściem, unikalnością nick/CID, listą obecności i pełnymi testami ncdc NORMAL/reconnect. Historyczne opisy poniżej zachowują pierwotny zakres; wzmianki o planowanym podłączeniu/wyjściu/logowaniu dotyczą wcześniejszych wersji. Konta/hasła, czat, wyszukiwanie i przekazywanie transferów pozostają planowane.

ADCS szyfruje strumień ADC przez TLS, bez zmiany składni i bez STARTTLS. Źródła: [rozszerzenie ADCS](https://dc-protocols.github.io/ADC-EXT.html), [błędy I/O OpenSSL](https://docs.openssl.org/3.5/man3/SSL_get_error/) i [SSL_accept](https://docs.openssl.org/3.5/man3/SSL_accept/).

`adcs::Context` przed otwarciem portów wczytuje aktualny łańcuch certyfikatów PEM i zgodny, nieszyfrowany klucz prywatny PEM. Każda ścieżka musi prowadzić do zwykłego pliku o wielkości do 1 MiB. Zarządzane odnawianie może wymieniać pliki przez dowiązania symboliczne. Błędne lub niezgodne pliki uniemożliwiają start. Dla zarządzanych nasłuchów hub sprawdza również oczekiwany DNS SAN i systemowy łańcuch zaufania. Klient niezależnie weryfikuje tożsamość serwera.

Transport obsługuje TLS 1.2 i TLS 1.3 z wybranymi szyframi AEAD. Kompresja, renegocjacja, cache sesji i bilety sesyjne są wyłączone. Nasłuch wymaga certyfikatu końcowego. Jawne rozszerzenie użycia klucza musi dopuszczać `digitalSignature` dla wybranych szyfrów ECDHE. Klient sprawdza łańcuch zaufania i nazwę serwera. Hub weryfikuje konta ADC i ich uprawnienia.

```sh
./build/dc24h --adcs-listen 127.0.0.1:1512 \
  --tls-cert /etc/dc24h/tls/fullchain.pem \
  --tls-key /etc/dc24h/tls/privkey.pem
```

Dodaj jawne `--listen`, aby obok ADCS włączyć zwykły ADC. Wszystkie nasłuchy współdzielą limit połączeń. Ustawienia `max_tls_handshakes` i `max_tls_handshakes_per_ip` ograniczają liczbę miejsc zajętych przez niedokończone negocjacje. Reaktor wznawia operacje TLS po zdarzeniu oczekiwanym przez OpenSSL. Odszyfrowane dane planuje niezależnie od gotowości gniazda i opróżnia je w ograniczonych porcjach po sygnale zamknięcia gniazda. [Limity negocjacji](NEGOTIATION_SECURITY.md)

W DC++ i AirDC++ wpisz pełny adres `adcs://host:port` z nazwą hosta objętą certyfikatem ADCS. Każdy publikowany adres DNS (`A` lub `AAAA`) powinien prowadzić do nasłuchu ADCS. Po zestawieniu TCP klient wysyła TLS ClientHello. Termin negocjacji biegnie od przyjęcia i domyślnie wynosi 10 sekund. Wcześniejszy termin logowania lub bezczynności może zakończyć próbę. Gdy hub do terminu nie odczyta żadnych danych TLS, prywatny JSONL podaje `handshake_timeout` z etapem `no_tls_bytes_read`. Gdy klient zamknie TCP przed wysłaniem danych TLS, hub zapisuje `peer_closed`. [Pomoc DC++](https://dcplusplus.sourceforge.io/webhelp/get_started.html) · [AirDC++](https://github.com/airdcpp-web/airdcpp-webclient)

Pole `received_bytes` zlicza odszyfrowane dane ADC. Liczniki `handshakes` i `incomplete` zliczają ukończone i przerwane negocjacje TLS. Po zalogowaniu do ADC udane odczyty i zapisy odnawiają licznik bezczynności. Gdy hub rozpoczyna zamykanie, wysyła `close_notify` po ostatnich ramkach ADC i czeka na alert klienta w ramach tego samego terminu. Gdy klient pierwszy wyśle alert, hub odsyła `close_notify`. Błąd krytyczny TLS lub transportu od razu kończy sesję. [Dokumentacja zamykania TLS w OpenSSL](https://docs.openssl.org/3.5/man3/SSL_shutdown/)

Klucze przechowuj poza Git. Na Linuksie ustaw tryb `0600` albo `0640` z dostępem dla grupy usługi. Hub sprawdza rozmiar i czas modyfikacji pliku PEM po jego odczycie. Dla zarządzanych certyfikatów można używać dowiązań symbolicznych. Uruchom ponownie usługę, aby zastosować nowy certyfikat w nasłuchu niezarządzanym. Podczas zatrzymania usługi reaktor czeka na alert klienta do 250 ms po wysłaniu własnego alertu, w ramach ogólnego terminu zamknięcia. Testy obejmują negocjacje ncdc przez ADCS. [Certyfikat testowy](../us/ADCS_TLS.md) · [Testy](TESTING.md)

Ścieżki TLS można teraz podać w INI; względne odnoszą się do jego katalogu. `--check-config` wczytuje certyfikat i klucz bez otwierania portów/logu. Zobacz [konfigurację](CONFIGURATION.md).

Od alpha-0.1.7 wspólne limity IP działają przed alokacją sesji TLS. Termin bezwzględny sprawdzany jest przed uznaniem negocjacji za ukończoną. Zobacz [SECURITY.md](SECURITY.md).
