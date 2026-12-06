# beta-0.9.x — Etap I (0.9.1–0.9.4), przewodnik operatora

Status: **rozpoczęty; nieodebrany**. [Zadanie #242](https://github.com/adrianf87/dc24h.eu-high-starter/issues/242) i [Draft PR #243](https://github.com/adrianf87/dc24h.eu-high-starter/pull/243). Kod na gałęzi `beta-0.9.x-stage-full` nie został scalony ani wdrożony.

## 0.9.1 — Zgodność klientów ADC/ADCS

Jedynym klientem z wykonanymi testami procesowymi i zweryfikowanymi hashami pakietu APT oraz binarki na GitHub-hosted Ubuntu 22.04/24.04/26.04 pozostaje **ncdc**. DC++ i AirDC++ są oznaczone jako **nieprzetestowane**; EiskaltDC++ jest wyłącznie kandydatem do późniejszego sprawdzenia rzeczywistej binarki. Symulowane gniazda Python nie zastępują niezależnego klienta. Raport `beta09-stage1-interoperability.json` uczciwie podaje `stage1_complete: false` do czasu kwalifikacji drugiego klienta.

Weryfikator `beta07_client_evidence.py` sprawdza dokładny obraz Ubuntu, uwierzytelniony SHA-256 APT .deb, zainstalowaną wersję, `dpkg --verify`, hash rzeczywistego binarium, SHA checkout i JUnit CTest dla haseł, TTH, SUP/INF/tożsamości i transferów. DC++ nie ma fixture natywnego Linux, a AirDC++ przypiętej kompilacji/binarium i testu procesu. EiskaltDC++ wymaga przeglądu Ownera przypiętego binarium/licencji i wersji Ubuntu, uwierzytelnienia digestów APT i binariów oraz faktycznych testów connect/auth/search/transfer z ukończonym JUnit. Wynik raportu `result: partial_evidence_only` pozostaje nawet przy zaliczeniu wszystkich podłączonych testów.

## 0.9.2 — Cofnięcie uprawnień

Hub C++ używa migawki kont wczytanej podczas startu; zapisu w MariaDB **nie wolno** traktować jako natychmiastowego unieważnienia działających sesji. Poprawna procedura w środowisku odizolowanym:

1. Zatrzymaj zapis kont i nowe logowania w kontrolowanym oknie administracyjnym.
2. W transakcji zmień status/revision dokładnego konta, zatwierdź i zweryfikuj wynik; `ROLLBACK` nie publikuje żadnej zmiany.
3. Zatrzymaj hub, rozłącz istniejące sesje i uruchom go ponownie na zatwierdzonej migawce.
4. Zweryfikuj odmowę logowania wyłączonego konta na ADC i ADCS. W razie awarii restartu zachowaj stan **NO-GO**, bez cofania decyzji o odebraniu dostępu.
5. Ponowne nadanie dostępu wymaga nowej zatwierdzonej transakcji, kontrolowanego restartu i świeżego GPA/PAS.

Automatyczne odświeżanie polityki, generacje i unieważnianie bez restartu wymagają osobnej decyzji Ownera — **nie zostały wdrożone**.

Izolowany test sprawdza również transakcję aktualizującą status/revision i ROLLBACK, po którym rzeczywiste konto fixture pozostaje aktywne. Dopiero commit wyłączenia, kontrolowany stop i rozłączenie starych sesji TCP i TLS oraz restart wymuszają odmowę obu nowych logowań.

Granice potencjalnego przyszłego odświeżenia (oddzielna decyzja architektoniczna):
1. Jedyny writer zatwierdza w transakcji monotoniczną generację polityki z pełnym statusem, rolami i grantami. Niekompletna/wycofana transakcja nie publikuje generacji.
2. Ograniczona operacja tylko OWNER (nie dane sieciowe ani zapytanie do DB w każdej ramce reaktora) pobiera i waliduje kompletną migawkę; błąd schematu/wersji lub częściowego odczytu utrzymuje odświeżenie wyłączone i zwraca prywatną odmowę.
3. Pod jawną barierą polityki reaktor unieważnia sesje niespełniające nowych zasad, drenuje stare kolejki wysyłki do ustalonego deadline i atomowo publikuje całą migawkę.
4. Restart, błąd odświeżenia, równoległy zapis, stare generacje i rollback wymagają oddzielnych testów deny-by-default i procedury rollbacku przed włączeniem funkcji.

## 0.9.3 — Transfery i NAT

Testy loopback obejmują SCH/RES (TTH), CTM/RCM, aktywne/pasywne profile i IPv4/IPv6 oraz odmowę niezgodnej rodziny adresowej. Nie gwarantują działania przez CGNAT, NAT symetryczny, zapory wielu maszyn ani publiczny IPv6. Nie dopuszczaj obejścia kontroli tokenu, SID, adresata czy limitu prób w trybie zgodności.

Szczególny przypadek negatywny: reklamowana przeciwna rodzina TCP4/TCP6 bez adresu tej rodziny; RCM musi być odrzucone bez przekazania żądania odbiorcy. Przywrócenie pierwotnego feature ponownie dopuszcza poprawne ścieżki. Test obejmuje również fencing tokenu Ownera, błędne ramki, rozłączony SID, liczby dopuszczeń/odmów i zanonimizowany status/logi. Obejścia warunków stanu aktywnego, tożsamości sesji/źródła/odbiorcy, zakresu tokenu i limitów niedozwolone.

## 0.9.4 — Cykl życia zaufania ADCS

Testowana jest poprawna ścieżka CA i SAN `localhost`, odmowa niewłaściwego hosta/SNI i obcego CA, TLS 1.2/1.3 oraz istniejące przypadki rotacji, wygaśnięcia i niedopasowanego klucza. Nie wyłączaj weryfikacji nazwy i CA po stronie klienta; nie stosuj fallbacku do nieszyfrowanego ADC. To nie jest deklaracja serwerowej listy dozwolonych SNI.

Nowy test OpenSSL generuje jednorazowy CA-signed leaf z ograniczonym SAN; dla TLS 1.2 i 1.3 weryfikuje prawdziwy handshake localhost, odmowę złej nazwy DNS i IP zamiast hosta, inny CA o tej samej nazwie podmiotu. Istniejące testy obejmują wymianę certyfikatu, odrzucenie starego CA po restarcie, brak cichego live-reload SSL context, zły klucz, wygasły leaf, politykę AEAD i brak downgrade. SNI wysyłany przez klienta i porównywany z oczekiwaną nazwą certyfikatu; nie deklarujemy serwerowej allowlisty SNI.

## Odbiór i bezpieczeństwo

Wymagane są wyłącznie GitHub-hosted Ubuntu 22.04, 24.04 i 26.04, pełne testy na ostatecznym SHA, brak niepowodzeń oraz oddzielny Fix Pass 1. Nie publikuj surowych logów, haseł, tokenów, prywatnych kluczy ani danych użytkowników. CI uruchomione po push jest **oczekujące**, nie zaliczone. Nie ma zgody na merge, produkcyjne wydanie, migrację ani wdrożenie.

Workflow `build.yml` zapisuje beta09-stage1-interoperability.json dopiero po pełnym CTest i ścisłej kontroli dowodów ncdc/beta08. Odrzuca brakujące, nieudane, pominięte, podwójne i wrong-head przypadki. Wynik zagregowany, syntetyczny i niekompletny dla kwalifikacji drugiego klienta. Fix Pass 1, kwalifikacja dodatkowego niezależnego klienta, live-refresh, main merge i produkcja wymagają osobnych jawnych poleceń Ownera.

[Opis techniczny EN/US](../us/BETA_0.9_STAGE_I.md).
