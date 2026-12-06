# Etap III — ręczna wymiana i rollback certyfikatu Let's Encrypt

**Status: wymiany certyfikatu na żywo NIE WYKONANO.** Syntetyczna weryfikacja certyfikatu i rollback pary są osobno testowane na GitHub-hosted Ubuntu. OWNER wyłączył celowe restarty VPS/usługi z kwalifikacji etapu III 26.11.2026. Procedura wyłącznie dla przyszłego niezależnie zatwierdzonego utrzymania, nie dla odbioru. OWNER musi jawnie zatwierdzić wymianę, ewentualną przerwę i okno rollbacku. Najpierw sprawdzić SSH, konsolę dostawcy, operatorów i [preflight systemd](PUBLIC_STAGE_III_SYSTEMD.md).

Usługa czyta /etc/dc24h-stage3/tls/fullchain.pem i /etc/dc24h-stage3/tls/privkey.pem. Certbot i Let's Encrypt zarządzają własnymi live/archive. Odnowioną parę uzyskać w zatwierdzonym procesie i używać rozwiązanych zaufanych ścieżek tylko do odczytu. Wyłączyć śledzenie powłoki; operacje plikowe w prywatnej sesji Debian.

## Kontrola i przygotowanie

W zatwierdzonej powłoce root na Debian 13 użyć ścieżki binarium potwierdzonej w preflight systemd. Lokalnie sprawdzić stat: zwykłe pliki, nie dowiązania, root:dc24h-stage3, 0640, katalog TLS root:dc24h-stage3 0750. Przerwać przy niezgodności.

```bash
set -o pipefail
set +x
umask 077
stage3_unit=dc24h-stage3-adcs.service
stage3_name=server-747585786.dc24h.eu
stage3_dir=/etc/dc24h-stage3/tls
stage3_cert=$stage3_dir/fullchain.pem
stage3_key=$stage3_dir/privkey.pem

stat -c '%F %U:%G %a %n' "$stage3_dir" "$stage3_cert" "$stage3_key"
check_stage3_paths() {
  local file
  test -d "$stage3_dir" && test ! -L "$stage3_dir" || return 1
  test "$(stat -c '%U:%G:%a' "$stage3_dir")" = 'root:dc24h-stage3:750' || return 1
  for file in "$stage3_cert" "$stage3_key"; do
    test -f "$file" && test ! -L "$file" || return 1
    test "$(stat -c '%U:%G:%a' "$file")" = 'root:dc24h-stage3:640' || return 1
  done
}
check_stage3_paths
openssl x509 -in "$stage3_cert" -noout -issuer -dates -ext subjectAltName -fingerprint -sha256
openssl x509 -in "$stage3_cert" -noout -checkend $((30 * 86400))
```


Nieudana kontrola 30 dni oznacza termin odnowienia. Para rollbacku musi być ważna przez okno utrzymania. Jeśli aktualna para już nieważna lub niezgodna z fingerprintem endpointu, przerwać i uzyskać zgodę na odzyskanie incydentu.

Zdefiniować walidator pary; oba polecenia klucza haszują tylko wyprowadzony klucz publiczny. Sprawdzić publiczne metadane nowego certyfikatu i oczekiwaną zmianę względem obecnego leaf.

```bash
validate_stage3_pair() {
  local leaf=$1 key=$2 cert_digest key_digest
  openssl x509 -in "$leaf" -noout -ext subjectAltName |
    tail -n +2 | tr ',' '\n' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' |
    grep -Fx "DNS:$stage3_name" >/dev/null || return 1
  openssl x509 -in "$leaf" -noout -issuer -nameopt RFC2253 |
    grep -E "(^issuer=|,)O=Let's Encrypt(,|$)" >/dev/null || return 1
  openssl verify -purpose sslserver -verify_hostname "$stage3_name" \
    -CAfile /etc/ssl/certs/ca-certificates.crt -untrusted "$leaf" "$leaf" || return 1
  cert_digest=$(openssl x509 -in "$leaf" -noout -pubkey |
    openssl pkey -pubin -outform DER | sha256sum) || return 1
  key_digest=$(openssl pkey -in "$key" -pubout -outform DER | sha256sum) || return 1
  test "$cert_digest" = "$key_digest"
}
```


Ustawić stage3_renewed_cert i stage3_renewed_key na zweryfikowane bezwzględne ścieżki źródłowe. Nowy certyfikat musi obejmować całe okno i wydłużać ważność. Kopię przechować w miejscu kontrolowanym przez root przez zatwierdzony okres, odnotować referencję w prywatnym rejestrze zmian.

```bash
stage3_backup=$(mktemp -d /root/dc24h-stage3-tls-backup.XXXXXXXX)
install -m 0600 "$stage3_cert" "$stage3_backup/fullchain.pem" &&
  install -m 0600 "$stage3_key" "$stage3_backup/privkey.pem" &&
  validate_stage3_pair "$stage3_backup/fullchain.pem" "$stage3_backup/privkey.pem"
validate_stage3_pair "$stage3_renewed_cert" "$stage3_renewed_key"
openssl x509 -in "$stage3_renewed_cert" -noout -issuer -dates -ext subjectAltName -fingerprint -sha256

stage3_staging=$(mktemp -d "$stage3_dir/.replacement.XXXXXXXX")
install -m 0600 "$stage3_renewed_cert" "$stage3_staging/fullchain.pem" &&
  install -m 0600 "$stage3_renewed_key" "$stage3_staging/privkey.pem" &&
  validate_stage3_pair "$stage3_staging/fullchain.pem" "$stage3_staging/privkey.pem"
```


Każda walidacja i kopia musi się powieść przed dalszym krokiem. Zachować kopię, staging i oczekiwane publiczne fingerprinty dla operatora rollbacku.

## Wymiana obu kopii usługi i restart

Tylko w zatwierdzonym oknie przy gotowym niezależnym obserwatorze. Zatrzymać jednostkę przed zmianą któregokolwiek pliku. Przy błędzie przerwać sekwencję i wykonać rollback przy nieaktywnej jednostce. Po zastosowaniu ponownie sprawdzić właściciela root i odczyt grupowy.

```bash
systemctl stop "$stage3_unit" &&
  test "$(systemctl show "$stage3_unit" -p ActiveState --value)" = inactive &&
  chown root:dc24h-stage3 "$stage3_staging/fullchain.pem" "$stage3_staging/privkey.pem" &&
  chmod 0640 "$stage3_staging/fullchain.pem" "$stage3_staging/privkey.pem" &&
  mv -T -- "$stage3_staging/fullchain.pem" "$stage3_cert" &&
  mv -T -- "$stage3_staging/privkey.pem" "$stage3_key" &&
  runuser -u dc24h-stage3 -- "$stage3_binary" --config /etc/dc24h-stage3/dc24h.ini --check-config &&
  systemctl start "$stage3_unit" &&
  systemctl is-active "$stage3_unit"
```


Z niezależnej sieci sprawdzić CA/SAN/ważność i zgodność publicznego fingerprintu z zatwierdzoną wymianą. ncdc i drugi gość: reconnect i czat z przypisaniem nadawcy w obie strony. Opcjonalny KEYP przekazywać niezależnie uwierzytelnionym kanałem OWNER; powracający klient ze starym pinem potrzebuje zweryfikowanej aktualizacji.

## Odtworzenie znanej dobrej pary przy błędzie

Rollback przy nieudanej instalacji któregokolwiek pliku, błędzie walidacji konfiguracji, braku odzyskania w oknie lub braku niezależnie potwierdzonego TLS/czatu. Z uprawnionym operatorem przygotować oba pliki kopii na tym samym systemie plików co usługa, zwalidować, zatrzymać jednostkę, wymienić oba, zwalidować konfigurację i uruchomić tę samą jednostkę.

```bash
stage3_restore=$(mktemp -d "$stage3_dir/.restore.XXXXXXXX")
install -o root -g dc24h-stage3 -m 0640 "$stage3_backup/fullchain.pem" "$stage3_restore/fullchain.pem" &&
  install -o root -g dc24h-stage3 -m 0640 "$stage3_backup/privkey.pem" "$stage3_restore/privkey.pem" &&
  validate_stage3_pair "$stage3_restore/fullchain.pem" "$stage3_restore/privkey.pem" &&
  systemctl stop "$stage3_unit" &&
  test "$(systemctl show "$stage3_unit" -p ActiveState --value)" = inactive &&
  mv -T -- "$stage3_restore/fullchain.pem" "$stage3_cert" &&
  mv -T -- "$stage3_restore/privkey.pem" "$stage3_key" &&
  runuser -u dc24h-stage3 -- "$stage3_binary" --config /etc/dc24h-stage3/dc24h.ini --check-config &&
  systemctl reset-failed "$stage3_unit" &&
  systemctl start "$stage3_unit" &&
  systemctl is-active "$stage3_unit"
```


Sprawdzić wcześniejszy fingerprint, zaufany TLS, oba logowania i przypisany czat z niezależnej sieci. Jeśli rollback zawiedzie, przerwać powtórzenia, zachować kopię i ograniczony dziennik oraz eskalować do OWNER z aktualnym stanem jednostki i SSH. Dowody: publiczny fingerprint, ważność, SAN/wystawca, zgodność pary i trybów, czasy UTC, dostępność SSH, stan usługi, wyniki klientów i wynik rollbacku. Zapisać SHA-256 dowodów i recenzenta. Rzeczywistą wymianę i rollback traktować jako odrębne wyniki, aż operator zaobserwuje każdy z nich.

[Oryginał EN/US](../us/PUBLIC_STAGE_III_CERTIFICATE.md).
