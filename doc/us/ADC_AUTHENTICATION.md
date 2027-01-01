# ADC Authentication — alpha-0.7.8

Build 27 publishes user-list flags from the role verified at password login. Registered and VIP accounts receive `CT2` and a lock at the start of the displayed description. Moderators and operators receive `CT6`, administrators `CT14`, and Owners `CT22`. DC++ displays the operator key for the operator flag. Authorization uses the trusted session role. [ADC protocol](https://dc-protocols.github.io/ADC.html) · [DC++ icons](https://dcplusplus.sourceforge.io/webhelp/faq_different_icons.html)

**Build 24 (current change):** for every ADC and ADCS connection (including guests and when account authentication is disabled), the hub verifies CID = Base32(Tiger-192(decoded PID)) in the initial BINF before nickname/CID collision checks, guest admission or a GPA/PAS challenge. A mismatched pair produces ISTA 227, IQUI and disconnection. A valid pair does not authenticate an account: registered nicknames require the correct password regardless of CID. CID is live connection data only (including duplicate checks and explicit ban enforcement), never written at login or read from stored identity mappings for authentication. PID is neither published nor persisted. Account name (or legacy assigned nickname), correct ADC password and active status govern admission. New credentials can be enrolled without an identity row; existing rows and encrypted records remain compatible without automatic deletion. The directory limit counts all accounts, including disabled ones. A reserved nickname without ADC credentials cannot fall back to guest access. New unmapped credentials require ADCS; legacy credentials retain their configured TLS policy. Explicit CID bans and legacy administrative operations are separate from login. The CID-binding descriptions below are historical.

**alpha-0.9.6 Account security:** [Passwords, GPA/PAS and secret protection](ACCOUNT_SECURITY.md) requires a byte-different ADC password at enrollment and decrypts that password only after account admission. The historical notes below keep their original scope. Schema v9 is unchanged. T02 and T03 stay open.

**alpha-0.8.5 Ban Core:** [Persistent account/CID/IP admission blocks](BAN_CORE.md) add explicit schema v8, proven create/revoke, startup enforcement and expiry. Admin Core now has ten maintenance actions; users.ban/blocks.manage are implemented. This supersedes earlier schema-v7/ban-pending statements.

**alpha-0.8.1 Permissions:** [the seven-role permission model](PERMISSIONS.md) adds exact capability keys, explicit rank checks, constrained VIP delegation, Guest-aware kicks and transactional maintenance role assignment. Explicit migration v7 broadens stored account roles without changing earlier SQL. Mute, bans, audit browsing and configuration writes remain policy definitions with engines pending. Global limits still apply to Owner.

**alpha-0.7.15 Configuration:** [database and login startup policy](DATABASE_AUTH_CONFIGURATION.md) adds shared effective timeout resolution, strict disabled-mode authentication bounds, a redacted --show-configuration preview and a bilingual read-only Configuration page. Secrets/private paths stay outside public snapshots; changes require validation and restart. CI verifies four logical CPUs per runner and derives parallelism from nproc, without a fixed test-worker cap or waiting for remote completion.

**alpha-0.7.12 Anti-Bruteforce:** [shared login attempt limits](ANTI_BRUTEFORCE.md) add bounded global/IP/account token buckets, automatic refill and generic terminal refusals across ADC/ADCS and reconnects. Success does not refund attempts; all roles are limited. Counters remain in memory and do not change account data.

**alpha-0.7.11 Account Management:** [trusted password change, disable and reset](ACCOUNT_MANAGEMENT.md) now compose atomic account/credential writes with fresh password proof, revision checks and ADC credential removal. Perform these operations with the hub stopped, then explicitly reenroll/reactivate as appropriate and restart. No live reload, new SQL migration or public management endpoint.

**alpha-0.7.10 Roles:** [validated account roles](ROLES.md) now bind to ready authenticated sessions, seed Search/Transfers grants and authorize staff revocation of lower-role sessions. Global limits and explicit connection restrictions still apply. Stored role changes require restart; no new SQL migration or public administration endpoint.

**alpha-0.7.9 Auth Sessions:** [connection-bound account sessions](AUTH_SESSIONS.md) add atomic readiness binding, trusted account-filtered lookups and per-connection revocation. Closing clears authentication immediately. No new SQL migration, automatic role grants or browser sessions are added. CI uses [GitHub-hosted runners](GITHUB_CI.md) and is not awaited.

Account-backed ADC GPA/PAS is implemented on the existing TCP/TLS reactor. The branch starts from main `a20abc38e731e9cb94b3fbf73aa080e2ccaf273d`; merging requires a separate instruction. Existing guest login remains available for identities absent from the account directory.

## Separate credentials and key

The account password retains its existing fixed-cost scrypt verifier, unchanged. ADC's [GPA/PAS protocol](https://dc-protocols.github.io/ADC.html) requires the original password bytes to compute Tiger(password || challenge). A scrypt verifier cannot produce this response. Following the explicit project decision, a separate ADC password is therefore stored encrypted, never as plaintext, in MariaDB schema v6 (`dc24h_account_adc_credentials`). Use a distinct ADC password.

The envelope is `DC24HADC1` (9 bytes), a random 12-byte nonce, AES-256-GCM ciphertext and a 16-byte tag. Authenticated additional data binds the version, account ID and creation timestamp. Tampering, reassignment or a wrong key fails closed. The password policy matches Registration: at least 15 Unicode scalars, at most 1024 UTF-8 bytes, no C0/DEL; bytes, spaces and composition remain exact.

Generate the external 32-byte key as the hub's service user, in an administrator-provisioned private directory:

```sh
umask 077
openssl rand -hex 32 > /etc/dc24h/adc.key
chmod 600 /etc/dc24h/adc.key
```

The file contains exactly 64 lowercase hex characters and optionally one final newline. It must be a regular, single-hardlink file owned by the effective process UID, with no group/other access and no final symlink. Keep it outside the database and repository and back it up separately. It cannot alias the configuration, database password, API token or TLS files. Log/API targets cannot alias it. Losing the key makes existing ADC credentials unusable; copying it with the database permits decryption. Automatic rotation/recovery/reset is not implemented. The service-owned plaintext/key/challenge buffers are wiped; caller buffers, provider internals, OS dumps and backups remain outside that guarantee.

## Provisioning and startup

1. Explicitly run `dc24h --config /etc/dc24h/dc24h.ini --migrate-database` with migration privileges. SQL 1–5 is unchanged; v6 adds only the encrypted ADC credential table. Startup never migrates automatically.
2. Create and activate the account. A legacy mapping can supply a different ADC nickname. For unmapped accounts, use the account name and ADCS.
3. Use trusted local enrollment as described below, or the `AdcCredentialService` C++ API. Enrollment proves the account password, validates the requested ADC password and inserts a credential in one transaction. Rotate a credential through the account password change or reset workflow before re-enrolling. [Account management](ACCOUNT_MANAGEMENT.md)
4. Enable the configuration below and restart. The schema must be current/clean. The bounded immutable startup directory validates encrypted records before listeners open; invalid storage, key or credentials aborts startup with redacted errors. `--check-config` checks key safety/encoding and TLS files without connecting to MariaDB; it cannot verify database ciphertext. Database status/migration commands do not load account secrets.

```ini
[authentication]
enabled = on
key_file = /etc/dc24h/adc.key
max_accounts = 1024
require_tls = on
```

Configure MariaDB and ADCS listeners with their certificates. Authentication defaults off and requires an explicit key path. Relative key paths resolve from the INI directory. `max_accounts` accepts 1–4096 and counts all account rows, including disabled accounts and those awaiting enrollment. Exceeding it makes the catalog unavailable. The hub reads migration metadata, accounts, mappings and ADC credentials. Enrollment uses a separate trusted SQL connection with credential-verification and write privileges. [Configuration](CONFIGURATION.md)

## Account changes in Build 88

The hub reads a consistent account snapshot from MariaDB about once a second. A committed role change updates the live account role, WebAdmin presence and the ADC `CT` flag. The hub closes sessions that cannot satisfy the new role's user or share limits. A pending login affected by a role or credential change must reconnect. Disabling an account, removing or replacing its ADC credential, and changing its mapped nickname revoke the affected sessions. Registering a nickname also closes a guest session using that nickname.

The hub suspends registered access if the account refresh fails and resumes it after a complete read. Existing nickname reservations stay in effect during the failure. The hub logs `account_refresh_unavailable` and `account_refresh_recovered`. The authenticated status API reports the last account poll under `database.account_refresh`. Ban refresh runs independently.

After creating and activating a normal account, or changing its account password, use the local enrollment command to set its separate ADC password. The maintenance INI uses the hub database with a trusted SQL account that can enroll credentials.

```sh
dc24h-owner --config /etc/dc24h/owner-maintenance.ini --hub-enroll-account NAME \
  --adc-key-file /etc/dc24h/adc.key --password-file account.password \
  --adc-password-file adc.password
```

Use owner-only password files and the existing ADC key. The account password proves enrollment. Clients log in with the separate ADC password after the next refresh. The hub uses the account name unless a legacy ADC nickname is mapped. Owner and Pinger have dedicated enrollment commands. [Operators](OPERATORS.md) · [Pinger](HUB_COMMANDS.md#pinger-accounts)

## Wire behavior

After SUP/SID and validated BINF identity, the exact active account nickname/CID pair receives IGPA with 24 random bytes in canonical unpadded base32. After its final LF has been sent, one HPAS is accepted: canonical base32 of Tiger-192(password UTF-8 bytes || decoded challenge). Comparison uses CRYPTO_memcmp. Challenges are fresh per connection and consumed on every attempt; early/malformed/wrong/replayed PAS fails. Unknown nickname and CID together retain guest behavior. If either is reserved, a mismatched pair, disabled account or missing ADC credential is refused without guest fallback or user-list publication. Authentication refuses plain ADC by default. `require_tls=off` is an explicit operator opt-in for trusted isolated ADC tests; it permits captured fast-Tiger responses to be attacked offline.

Only successful PAS admits a registered session. Successful PAS precedes public user-list admission. The existing own-BINF final-LF barrier still precedes session readiness and chat/search/transfers; welcome follows the own BINF in the output queue. Account association is visible through the trusted LoginHub accessor only after readiness. Roles are not automatically granted and last-login metadata is not updated. Authenticated sessions cannot rename away from their mapped nickname/CID; guests cannot rename into reserved identities. Wire refusal uses generic `ISTA 223 Authentication failed`, with existing bounded output and timeouts. Logs do not include passwords, GPA/PAS payloads or ciphertext.

## Verification

`adc.authentication` covers independent Tiger/base32 fixtures, output-order barriers, malformed/replayed PAS, cryptographic/allocation failures, erasure and lifecycle admission. `accounts.adc_authentication.process` uses a disposable MariaDB, real AES-GCM/scrypt, a runtime user without scrypt-table access, encryption tampering/wrong-key/duplicate checks, real TCP/TLS traffic and ncdc over ADC and ADCS. ncdc proves wrong-password refusal, reconnect with a new challenge, correct-password admission, welcome and chat. Migration tests cover v5→v6 preservation and dirty-history refusal. Existing guest protocol tests remain. The remote run is started without waiting for completion.
