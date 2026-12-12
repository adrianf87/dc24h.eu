# Plan odbioru RC.2 Build 59–64

Przegląd [audytu alpha-0.1](AUDIT_ALPHA_0.1.md) i etapu
[alpha-0.2.1](ROADMAP.md) opiera się na [Build 58](https://github.com/adrianf87/dc24h.eu/commit/908bf0b745bf2a354b2305703146788458838acb).
Dla każdego warunku zapisz SHA kandydata, uruchomienie i próbę workflow,
środowisko, wynik oraz ewentualną zgodę operatora. Uruchomienie produkcyjne
wymaga dowodów z docelowej instalacji i decyzji Ownera.

## Ustalenia audytu historycznego

| Ustalenie | Obecny dowód i pozostałe warunki |
| --- | --- |
| A01, A03 | CTest `project.metadata` sprawdza metadane wersji, parę instrukcji EN/PL i manifest aktualizacji. Testy WebAdmina sprawdzają rewizję i język odnośników. |
| A02 | Obowiązkowa konfiguracja integracji sprawdza dostępność MariaDB, Apache, systemd i ncdc. `CI (C++ and WebAdmin)` wymaga macierzy Ubuntu, podglądu Chromium, ASan, UBSan i kontroli syntetycznego merge’a dla PR. |
| A04 | [Roadmapa](ROADMAP.md) dokumentuje historyczne etapy alpha-0.2. Poniższe warunki dotyczą bieżącej linii wydania. |
| A10, A11 | Testy [logowania gościa](ADC_LOGIN.md), [logowania zdarzeń](LOGGING.md) i transportu sprawdzają wymianę ADC/ADCS, limity wysyłki i asynchroniczny zapis logów. Długotrwałe działanie wymaga dowodów z Build 63. |
| A12 | Prywatna [gotowość](API.md) z tokenem bearer obejmuje Core i pełny zestaw skonfigurowanych nasłuchów ADC/ADCS. SQL, SMTP i ścieżki użytkownika mają odrębne warunki odbioru poniżej. |
| A13 | [Stage V](STAGE-V-SECURITY-E2E-ACCEPTANCE.md) obejmuje izolowane testy sesji, uprawnień i transportu. Pozostaje niezależna weryfikacja dostępu z Internetu, rzeczywiste SMTP i odzyskiwanie. |
| A14 | Migracje natywne wprowadzają trwałe [konta](DATABASE_MIGRATIONS.md). Build 61 wymaga odtworzenia obu baz, dostępu i pasujących plików wykonawczych. |
| A15 | [Sanityzery i fuzzing](../../.github/workflows/beta08-hardening.yml), [CodeQL](../../.github/workflows/beta07-codeql.yml) i [główny workflow](../../.github/workflows/build.yml) obejmują macierz Ubuntu. Wymagane są aktualne dowody z klientów i Debiana. |

## Build 59 — instalacja WebAdmina

- [x] Potwierdź synchronizację danych i katalogów oraz ponowienie po awarii przed i po podmianie.
- [x] Potwierdź ciągłość adresów zasobów poprzedniej wersji w okresie przejściowym.
- [x] Potwierdź ograniczoną retencję kopii i ochronę ostatniej sprawnej wersji.
- [x] Sprawdź aktywną kartę Chromium i opóźnione żądania zasobów podczas aktualizacji.

Na Ubuntu 24.04 przeszły `webadmin.install` i test podglądu w Chromium.
Wymagane zadanie CI `webadmin-static-preview` powtarza test przeglądarkowy.
Testy instalatora wymuszają awarie synchronizacji i przerwanie procesu
w izolacji. Kwalifikacja docelowego nośnika wymaga próby odzyskania w
docelowym środowisku testowym. [Instrukcja WebAdmina](WEBADMIN.md)

## Build 60 — CI i integralność artefaktów

- [ ] Zapisz pozytywny wynik testu merge’a i testów dokładnego SHA brancha PR.
- [x] Zweryfikuj wymagane statusy i regułę aktualności PR względem `main`.
- [ ] Pobierz archiwum WebAdmina z udanego uruchomienia na `main` i zweryfikuj podpisane atestacje pochodzenia i SBOM względem rewizji i workflow.

[Aktywny zestaw reguł](https://github.com/adrianf87/dc24h.eu/rules/28044788)
wymaga aktualnej gałęzi oraz statusów `CI (C++ and WebAdmin)`, bramki
dowodów Stage III, Stage IV, prywatnego stanu i CodeQL na Ubuntu 22.04,
24.04 i 26.04. Build 59 dodaje test merge’a do zbiorczego statusu CI
oraz [workflow atestacji WebAdmina](../../.github/workflows/webadmin-provenance.yml).
Pełną odtwarzalność trzeba potwierdzić niezależnymi kompilacjami z
udokumentowanym zestawem narzędzi.

## Build 61 — baza i odzyskiwanie

- [ ] Odtwórz dopasowaną kopię obu schematów MariaDB, plików huba i WebAdmina, inwentarza, konfiguracji, grantów i wymaganych kluczy w izolacji. Porównaj historię, liczebność i relacje.
- [ ] Przećwicz aktualizację i cofnięcie wersji z przerwaniem każdej fazy. Sprawdź współdziałanie poprzedniego backendu, UI, baz i uwierzytelnienia.
- [ ] Przećwicz zatwierdzoną procedurę odzyskania dostępu po utracie skrzynki Ownera. Sprawdź dostęp, unieważnienie sesji i wpisy audytu.

[Instrukcja aktualizacji offline](SERVER_UPGRADE.md) · [Audyt aktualizacji](SERVER_UPGRADE_AUDIT.md) · [Wyniki Stage V](STAGE-V-SECURITY-E2E-ACCEPTANCE.md)

## Build 62 — bezpieczeństwo publiczne

- [ ] Uzyskaj niezależny przegląd dostępu z Internetu i ochrony danych dla docelowej nazwy i tras WebAdmina.
- [ ] Potwierdź rzeczywiste dostarczanie SMTP, wygasanie OTP i logowanie przez HTTPS w docelowej instalacji.
- [ ] Zapisz wynik odnowienia z harmonogramu Certbot, działania hooka, podjęcia nowego certyfikatu przez usługę i ciągłości obsługi klientów.

[Odnowienie TLS](TLS_AUTO_RENEWAL.md) · [Kwalifikacja Stage V](STAGE-V-SECURITY-E2E-ACCEPTANCE.md)

## Build 63 — interoperacyjność i obciążenie

- [ ] Zapisz wersje i wyniki logowania, obecności, wyszukiwania, czatu oraz negocjacji transferu dla DC++, AirDC++ i ncdc przez ADC i ADCS.
- [ ] Przeprowadź długotrwałe testy obciążenia i kontrolowanego przeciążenia na izolowanym hoście. Zmierz opóźnienia, limity zasobów i powrót do stanu wyjściowego.
- [ ] Zakwalifikuj Debian 12 i 13 w osobnych tymczasowych instalacjach. Zapisz wersje pakietów i to samo SHA kandydata.

[Macierz Stage III](PUBLIC_STAGE_III_QUALIFICATION.md) · [Testy obciążeniowe](STRESS.md)

## Build 64 — decyzja o wydaniu

- [ ] Sprawdź aktualność instrukcji operatora PL i EN dla docelowego SHA.
- [ ] Zbierz pełną macierz CI dla dokładnego SHA, w tym CTest, Chromium, CodeQL, ASan, UBSan, TSAN, fuzzing, testy stanu i awarii.
- [ ] Zamknij warunki P0/P1 dowodami z przewidzianego środowiska wdrożenia.
- [ ] Zapisz decyzję Ownera GO/NO-GO.

[Kontrakt regresji ADC](ADC_PROTOCOL.md#kontrakt-parsera-w-rc2-build-59)
obejmuje układy BASE, składnię nazw i liczb, limity selektorów, porównanie
NFC, serializację i odzyskiwanie sesji NORMAL po TCP i TLS.
