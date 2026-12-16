# Etap III — workflow i dowody dla dokładnego commita

**AKTUALNY ZAKRES OWNER (2026-11-27):** Pozostają tylko istniejące GitHub-hosted CI i formalny przegląd OWNER. Nie uruchamiać nowych niezależnych snapshotów DNS A/PTR lub ADCS dla najnowszego SHA, realnego DC++ ani testów ingress/zapory/portów Contabo. Wyłączone są również kontrolowane restarty VPS i działającego ADCS. Polecenia rozszerzone i snapshot poniżej dokumentują wyłącznie historyczne, wielokrotnego użytku możliwości workflow, nie instrukcje dla tego odbioru. Przed scaleniem wymagane osobne OWNER STAGE III ACCEPTANCE GO oraz OWNER MERGE GO. [Aktualna lista](PUBLIC_STAGE_III_QUALIFICATION.md).

Publiczny hub gości: `adcs://server-747585786.dc24h.eu:1512` pod `62.171.156.32`. [Raport kwalifikacji](PUBLIC_STAGE_III_QUALIFICATION.md).

## Automatyczna kwalifikacja PR i main

`.github/workflows/public-stage3-qualification.yml` pobiera dokładny SHA kandydata. Build offline, pełny odpowiedni CTest, weryfikacja przykładu systemd, dwóch klientów loopback, fixture TLS i stabilność działają na GitHub-hosted Ubuntu 22.04, 24.04 i 26.04. Stałe polecenia pakietów i systemd wykonują się w tymczasowych VM. Fixture systemd CTest używa systemowych narzędzi do weryfikacji offline i izolowanych jednostek przejściowych. Hub działa z nieuprzywilejowanego konta.

PR do main i push do main uruchamiają tę samą izolowaną matrycę. Raport oznacza publiczny TLS, porty, ncdc i dwóch klientów jako OUT OF SCOPE BY OWNER. Bramka wymaga kompletnych pozytywnych wyników izolowanych zadań dla dokładnego SHA.

Zadanie dowodowe pobiera niezmienne artefakty Actions i publikuje `stage3-qualification-report-<attempt>` z sumami. Pobrać artefakty tej samej próby i sprawdzić wewnętrzne manifesty z ich katalogów poleceniem `sha256sum -c SHA256SUMS`. Pełna kolejna próba wymaga ponownego pełnego workflow.

Workflow kompilują program `stage3_qualification` w C++20 z `cmake/stage3`. Podpolecenia `run` i `report` tworzą dowody i weryfikują matrycę. Test CTest `public.stage3.qualification` sprawdza offline spójność dowodów i warunki uruchomienia przez OWNER.

## Historyczna rozszerzona stabilność publiczna OWNER

Z konta OWNER w Actions wybierano `debian13-stage3-full-qualification.yml` zarejestrowany na chronionym main, zatwierdzoną gałąź i pełny zweryfikowany SHA. Próba trwa około 32–35 minut po zbudowaniu programu, a limit zadania wynosi 50 minut. Obejmuje maksymalnie dwóch syntetycznych gości i ograniczony harmonogram połączeń.

```bash
gh workflow run debian13-stage3-full-qualification.yml \
  --repo adrianf87/dc24h.eu \
  --ref test/stage3-public-adcs-final-qualification \
  -f confirmation=RUN_STAGE3_PUBLIC_EXTENDED_STABILITY \
  -f production_restarts_ack=false \
  -f premerge_phase=none \
  -f premerge_candidate_sha=REPLACE_WITH_VERIFIED_40_CHARACTER_SHA
```


Zapisać URL, dokładny SHA i przewidywany czas; w kolejce/w trakcie PENDING. Po zakończeniu przegląd `stage3-extended-evidence-<attempt>` w Artifacts. Historyczne publiczne snapshoty można cytować wyłącznie historycznie. Nie zlecać nowego dla tego odbioru.

## Historyczny snapshot przed/po

Ten sam workflow i SHA z `confirmation=RUN_STAGE3_UBUNTU_EXTERNAL_ONLY`; `premerge_phase=before` lub `premerge_phase=after` dla zmiany operacyjnej, `none` dla zwykłego kandydata; `production_restarts_ack=false`. Osobno upoważniony operator zapisuje faktyczne czasy utrzymania hosta w rejestrze Debian 13 i porównuje z niezależnymi snapshotami. Artefakt `stage3-external-snapshot-<phase>-<attempt>`.

**Wyjątek OWNER:** kontrolowany reboot VPS i celowy restart działającego ADCS usunięto z planu. Nie planować ich przy pomocy before/after. Nowy snapshot również wyłączony z odbioru. Brak dowodu zewnętrznego i restartu nie jest blokadą ani PASS.

Ref main jest dostępny po jawnie zatwierdzonym scaleniu. Każdy run dowodzi jedynie pobranego commita. Decyzja końcowa wymaga przeglądu OWNER i osobnego OWNER MERGE GO.

[Oryginał EN/US](../us/PUBLIC_STAGE_III_PREMERGE.md).
