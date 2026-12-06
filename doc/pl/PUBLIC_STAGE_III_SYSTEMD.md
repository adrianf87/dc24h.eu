# Opcjonalny runbook utrzymania i odzyskiwania ADCS na Debian 13

**Wyłącznie dokumentacja operacyjna — WYŁĄCZONA Z KWALIFIKACJI ETAPU III decyzją OWNER 26.11.2026.** Nie wykonywać kontrolowanego reboot VPS ani celowego restartu działającej jednostki dc24h-stage3-adcs.service w Issue #10 lub PR #24. Brak wyniku i warunki gotowości poniżej nie blokują odbioru. Odzyskiwanie na żywo niezweryfikowane. Dokument pozostaje dla przyszłego osobno zatwierdzonego utrzymania (np. odnowienie certyfikatu) lub incydentu.

OWNER musi zatwierdzić okno, operatora i osobę odpowiedzialną za rollback. Dwie sesje SSH z zatwierdzonej sieci, konsola dostawcy i niezależny obserwator. Przerwać przy nieudanym preflight lub braku dostępu operatora rollbacku.

## Przed oknem

Z niezależnej sieci potwierdzić TLS na TCP 1512 z hostname i publicznym CA. Dwie sesje gości, syntetyczny publiczny marker czatu w obie strony, czas UTC, wersje klientów i wynik. Jedną sesję pozostawić otwartą do obserwacji rozłączenia i odzyskania.

```bash
stage3_name=server-747585786.dc24h.eu
openssl s_client -connect 62.171.156.32:1512 -servername "$stage3_name" \
  -verify_hostname "$stage3_name" -verify_return_error -brief </dev/null
```


W zatwierdzonej sesji SSH na wybranym Debian 13 sprawdzić jednostkę, nieoczekiwane drop-in, usunięte działające binarium, niezgodny UID, równoległe utrzymanie lub drugi hub. Pełny wynik przeglądać prywatnie.

```bash
stage3_unit=dc24h-stage3-adcs.service
cat /etc/os-release
systemctl is-active "$stage3_unit"
systemctl show "$stage3_unit" -p Id -p FragmentPath -p DropInPaths -p User -p Group \
  -p ExecStart -p MainPID -p ActiveEnterTimestamp -p NRestarts -p Result
systemctl cat "$stage3_unit"
stage3_pid=$(systemctl show "$stage3_unit" -p MainPID --value)
stage3_binary=$(sudo -n readlink -e "/proc/$stage3_pid/exe")
printf '%s\n' "$stage3_binary"
sudo -n sha256sum "/proc/$stage3_pid/exe" "$stage3_binary"
sudo -n cat /opt/dc24h-stage3/manifest.json
sudo -n journalctl -u "$stage3_unit" --since '15 minutes ago' -n 80 --no-pager
```


Manifest ma identyfikować oczekiwany SHA, usługę i endpoint. Porównać hash działającego binarium z rejestrem i kopią na rozwiązanej ścieżce. Wdrożone SHA może różnić się od kwalifikowanego; odnotować oba.

Prywatnie sprawdzić listen=none, zatwierdzony bind ADCS i wyłączone bazę, uwierzytelnianie i API wewnętrzne. Nasłuchy i zaporę Debian oceniać razem z ingress dostawcy, przydziałem bezpośrednim/NAT. SSH dostępne i ograniczone zgodnie ze zgodą. Zweryfikować wyjątek HTTPS/ACME i routing vhost pod kątem WebAdmin/prywatnego API.

Przed oknem zabezpieczyć znany dobry fragment systemd, konfigurację, binarium i parę certyfikatu. Operator musi móc je odtworzyć. Nieudany restart zwykle da się odzyskać z niezmienionych artefaktów i zweryfikowanego startu.

## Przyszłe osobno zatwierdzone utrzymanie — nie test kwalifikacyjny

Po zatwierdzeniu przerwy przez OWNER i gotowości obserwatorów zapisać bazowy PID i czas startu. Restart tylko zatwierdzonej jednostki; monitorować stan i ograniczony dziennik.

```bash
stage3_window=$(date -u '+%Y-%m-%d %H:%M:%S UTC')
sudo -n systemctl restart "$stage3_unit"
systemctl is-active "$stage3_unit"
systemctl show "$stage3_unit" -p MainPID -p ActiveEnterTimestamp -p NRestarts -p Result
sudo -n journalctl -u "$stage3_unit" --since "$stage3_window" -n 80 --no-pager
date -u +%FT%TZ
```


Potwierdzić nowy czas aktywacji i tożsamość procesu, hash i SSH w drugiej sesji. Zewnętrzny obserwator ponawia TLS, reconnect pierwotnego gościa, logowanie drugiego i przypisany czat w obie strony. Zapisać czas odzyskania. Jeżeli dostępny, snapshot OWNER przed/po dla dokładnego commita.

Przerwać i rozpocząć odzyskanie, gdy w 30 sekund usługa nie wróci do active, wielokrotnie restartuje się, nie przechodzi TLS/czatu lub występuje nieoczekiwany nasłuch/awaria SSH. Po jednej kontrolowanej próbie odzyskania nie powtarzać. Zebrać systemctl show i ograniczony dziennik, potwierdzić artefakty i zwalidować konfigurację jako konto usługi.

```bash
# Use the previously verified absolute executable path from the running identity.
sudo -n runuser -u dc24h-stage3 -- "$stage3_binary" \
  --config /etc/dc24h-stage3/dc24h.ini --check-config
```


Jeżeli konfiguracja i artefakty odpowiadają preflight, upoważniony operator może wykonać `sudo -n systemctl reset-failed "$stage3_unit"`, następnie `sudo -n systemctl start "$stage3_unit"` gdy inactive/failed. Odtworzenie dobrej kopii jedynie w zatwierdzonym zakresie przy zatrzymanej jednostce. Dla pary TLS użyć [runbooka certyfikatu](PUBLIC_STAGE_III_CERTIFICATE.md). Powtórzyć kontrole active/TLS/czatu/SSH. Przy utracie SSH eskalacja przez konsolę dostawcy; szersze odzyskanie wymaga osobnej zgody.

## Zanonimizowany rejestr dowodów

| Pole | Wartość |
| --- | --- |
| Zgoda OWNER, operator, okno UTC | |
| SHA kwalifikacji i działającego wdrożenia | |
| Wersja i SHA-256 binarium przed/po | |
| Jednostka, fragment, zatwierdzone drop-in i tożsamość usługi | |
| Routing dostawcy/Debian, ekspozycja i polityka ingress | |
| SSH i konsola przed/po | |
| Stan active przed/po, różne PID i czasy UTC | |
| Niezależny TLS, reconnect i czat w obie strony przed/po | |
| Publiczny fingerprint i data wygaśnięcia | |
| Czas odzyskania, kategorie dziennika i wynik rollbacku | |
| Lokalizacja dowodów, manifest SHA-256 i recenzent OWNER | |
| Kwalifikacja restartu etapu III | REMOVED BY OWNER; NOT RUN |

[Oryginał EN/US](../us/PUBLIC_STAGE_III_SYSTEMD.md).
