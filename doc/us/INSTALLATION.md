# Debian / Ubuntu installation

## Interactive ADCS hub and WebAdmin installation

Run the installer from a reviewed checkout on a fresh Debian or Ubuntu systemd host.
Follow the [migration and rollback guide](REBRAND_MIGRATION.md) for existing installations.

```sh
# Interactive installation:
sudo ./scripts/install_dc24h.py

# Non-interactive installation from a private config file (recommended):
sudo cp config/install-dc24h.conf.example /root/install-dc24h.conf
sudo chmod 600 /root/install-dc24h.conf
# Edit /root/install-dc24h.conf, then run:
sudo ./scripts/install_dc24h.py --config /root/install-dc24h.conf
# To discard leftover inactive files / /etc/dc24h/installer.json from an aborted earlier attempt:
sudo ./scripts/install_dc24h.py --config /root/install-dc24h.conf --reset-install
```

- By default, WebAdmin and the ADCS hub bind to the server's **WAN** (non-loopback) IPv4 interface rather than `127.0.0.1`. Setting `WEBADMIN_BIND_IPV4` / `HUB_BIND_IPV4` to `auto`, `wan`, `0.0.0.0`, or leaving them blank automatically selects the server's external/WAN interface IPv4 (preferring the public IPv4 when assigned directly to the host, or the default-route interface IPv4 behind NAT).
- When using `--config`, every setting is loaded from the configuration file. Leaving `WEBADMIN_OWNER_PASSWORD`, `HUB_OWNER_PASSWORD` or `MARIADB_HUB_PASSWORD` empty or set to `auto` automatically generates distinct 32-character `[a-zA-Z0-9]` passwords and writes them to `CREDENTIALS_OUTPUT_FILE` (default `/root/dc24h-credentials.txt`, mode `0600`, `root:root`). Existing external passwords (`SMTP_PASSWORD`, and `MARIADB_ROOT_PASSWORD` when not using local socket auth) are never auto-generated.
- SMTP defaults to direct **SSL/TLS on port `465`** (`SMTP_SSL=true`, `msmtp` `tls_starttls off`). Set `SMTP_SSL=false` and `SMTP_PORT=587` if your provider uses STARTTLS.

- Prepare a verified Node.js 24 LTS distribution with npm. The default location is `/opt/node24-release`. See the [Stage IV operations guide](STAGE_IV_DEDICATED_SERVICE.md) for release verification.
- Have a trusted TLS certificate and matching key for each selected domain. The same certificate files can serve both endpoints when they share a domain. Enter the server's local interface IPv4 when NAT forwards traffic from the public IPv4.
- Select the public HTTPS and ADCS ports. WebAdmin defaults to `7178` and the hub to `1512`. Port `443` uses Apache's standard shared HTTPS listener. For another HTTPS port use an available address and port pair.
- Supply the MariaDB connection parameters: host (`127.0.0.1` for local or a hostname/IPv4 for an existing server), TCP port (`3306` by default), Unix socket (`/run/mysqld/mysqld.sock` for local socket auth, or `none` to use TCP `host:port`), database name and dedicated hub login (up to 27 lowercase letters, digits, and underscores, beginning with a letter; may be a new or already pre-created database/account), plus the MariaDB administrator login and password (press Enter for local root socket authentication). The hub, WebAdmin and the WebAdmin account service use distinct SQL accounts in the same database.
- If the selected database already exists and contains tables or routines from another installation, the installer can (with explicit confirmation) create a root-only SQL backup under `/var/backups/dc24h/` via `mariadb-dump`, optionally export existing non-owner `dc24h` users (accounts, password verifiers, verified emails, hub identities and bans), completely wipe all old tables/views/routines/events from that database, recreate the fresh schema, and import the exported users into the new tables (skipping conflicts with the newly created WebAdmin Owner and Hub Owner; imported hub identities must re-enroll ADC passwords under the new hub key).
- During installation, the installer records the installed software release (`dc24h.eu RC.1 Build 5`), hub and WebAdmin versions, the versioned database schema label (`dc24h_schema_versions`), and every file copied or generated on the host (`dc24h_installed_files` linked to `dc24h_installed_releases`, with SHA-256 digests for non-secret files and redacted hashes for secrets) in MariaDB so future upgrades can inspect installed versions, schema history and file locations.
- Choose a separate **WebAdmin Owner** login and password (minimum 15 characters) together with the email address that should receive WebAdmin enrollment and login codes, and choose a separate **Hub Owner** login and password (minimum 15 characters, distinct from WebAdmin Owner) for the first hub account. Optionally enter the 39-character ADC CID (ending in `A`, `I`, `Q`, or `Y`) of your client so that the installer binds the Hub Owner nickname to it, seals the Hub Owner password with a dedicated hub-owned key (`/var/lib/dc24h-stage3/adc.key`) and enables hub account authentication with every role (guest, registered, VIP, moderator, operator, administrator, owner). Press Enter to enroll the CID later. The installer stores the WebAdmin Owner email in lowercase and offers `admin@dc24h.eu` as the default. Use an authenticated SMTP account authorized to send as `admin@dc24h.eu`. The installer uses hidden password prompts, requires distinct WebAdmin Owner, Hub Owner, hub database and SMTP passwords, and asks for confirmation before installing approved missing packages and building with the detected or selected number of logical CPUs.

If preparation is interrupted, run the installer again with the same endpoints,
certificate paths, WebAdmin Owner login, Hub Owner login, database name, hub
login and socket. Re-enter the existing WebAdmin Owner email, hub SQL password
and Hub Owner ADC CID if those accounts were created.
Keep the root-only installation record `/etc/dc24h/installer.json` with the
matched private state and database backup.
Both existing Owner accounts keep their established passwords on retry; re-enter the Hub Owner password so the hub credential can be proven if not yet enrolled. Hub account changes are startup snapshots, so restart the hub after enrolling or changing Hub Owner credentials (a password change removes the hub credential; re-enroll it with `dc24h-owner --hub-enroll-owner`).

The Hub Owner account is active immediately on the hub (it has no WebAdmin mailbox and cannot sign in to WebAdmin), while the WebAdmin Owner account activates after the first email-code login in WebAdmin (and cannot be enrolled for hub ADC login). The Hub Owner credential is stored reversibly (AES-256-GCM, external key) so ADC GPA/PAS can verify it. Protect `/var/lib/dc24h-stage3/adc.key` and the database backup separately.

After preparation, check DNS, port ownership, TLS and SMTP delivery. The
[Stage IV operations guide](STAGE_IV_DEDICATED_SERVICE.md#start-smtp-qualification-and-https)
describes the SMTP probe. For an approved activation on the selected host, run
the following as root.

```sh
systemctl enable --now dc24h-stage3-adcs.service dc24h-stage4-webadmin.service
a2enmod ssl headers rewrite proxy proxy_http
a2ensite dc24h-stage4-webadmin
apache2ctl configtest && systemctl reload apache2
```

Connect to the hub using the printed `adcs://` URL and sign in to WebAdmin via
the printed HTTPS URL. Keep MariaDB, the WebAdmin loopback backend, and the
hub's Unix API private. Manage DNS, NAT, firewall and certificate renewal
through the host's deployment procedures.

## Build for local evaluation

Build 0.9.20-rc.1+build.5 for local evaluation and start it on a loopback listener.

**alpha-0.8.5 Ban Core:** [Persistent account/CID/IP admission blocks](BAN_CORE.md) add explicit schema v8, proven create/revoke, startup enforcement and expiry. Admin Core now has ten maintenance actions; users.ban/blocks.manage are implemented. This supersedes earlier schema-v7/ban-pending statements.

**alpha-0.8.2 Operators:** [Staff directory and local ownership provisioning/transfer](OPERATORS.md) supersede earlier ownership-bootstrap/transfer limitations. Schema v7 and ordinary Owner protections remain.

**alpha-0.8.1 Permissions:** [the seven-role permission model](PERMISSIONS.md) adds exact capability keys, explicit rank checks, constrained VIP delegation, Guest-aware kicks and transactional maintenance role assignment. Explicit migration v7 broadens stored account roles without changing earlier SQL. Mute, bans, audit browsing and configuration writes remain policy definitions with engines pending. Global limits still apply to Owner.

**alpha-0.7.15 Configuration:** [database and login startup policy](DATABASE_AUTH_CONFIGURATION.md) adds shared effective timeout resolution, strict disabled-mode authentication bounds, a redacted --show-configuration preview and a bilingual read-only Configuration page. Secrets/private paths stay outside public snapshots; changes require validation and restart. CI verifies four logical CPUs per runner and derives parallelism from nproc, without a fixed test-worker cap or waiting for remote completion.

**alpha-0.7.13 Database Resilience:** [explicit recovery and independent timeouts](DATABASE_RESILIENCE.md) add one owner-thread reconnect attempt, fresh password-file validation and protection against SQL replay or live transaction replacement. Schema v6 and startup authentication snapshots remain. CI uses GitHub-hosted Ubuntu 24.04 runners; remote completion is not awaited. This entry supersedes earlier descriptions of reconnect as unavailable.

**Increment delivered in alpha-0.3.12:** [Limits](LIMITS.md) adds configurable session/user ceilings shared by ADC/ADCS, bounded by the connection cap. SessionManager checks capacity transactionally; LoginHub rejects a full user registry before welcome/list preparation with ISTA 211 and own IQUI. Closing reservations count until cleanup. Earlier descriptions retain their historical scope.

**Increment delivered in alpha-0.2.10:** [Negotiation security](NEGOTIATION_SECURITY.md) adds pending admission caps, cumulative pre-readiness input budgets and shared pre-INF/Tiger attempt limits. Earlier release descriptions below retain their original scope.

**Increment delivered in alpha-0.2.9:** [STA/QUI](ADC_STATUS.md) adds semantic status/quit validation, source-checked B/D/E/F status routing, precise errors and bounded terminal ISTA/own-IQUI output. Historical descriptions below retain the behavior of their original releases.

**Integration delivered in alpha-0.2.8:** [Guest login](ADC_LOGIN.md) attaches the state/SUP/SID/INF/Tiger stack to the actual C++ TCP/TLS reactor with bounded ordered output, nickname/CID admission, public presence and complete ncdc NORMAL/reconnect tests. Historical stage descriptions below retain their original scope; statements that transport attachment/output/login were still planned describe those earlier versions. Registered-user authentication, chat, search and transfer dispatch remain planned.

Targets: Debian 12/13 and Ubuntu 22.04/24.04/26.04 LTS. Only the locally tested environment is claimed in [TESTING.md](TESTING.md); a target list is not proof of compatibility.

```sh
sudo apt-get update
sudo apt-get install build-essential cmake git python3 libutf8proc-dev libgcrypt20-dev libssl-dev openssl ncdc libmariadb-dev
git clone --branch main https://github.com/adrianf87/dc24h.eu.git
cd dc24h.eu
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
./build/dc24h --help
./build/dc24h --listen 127.0.0.1:1511
```

Run as an unprivileged account. The process stays in the foreground and stops with Ctrl+C or SIGTERM. It does not daemonize, create a PID file, edit firewall rules or install/start a system service automatically. [System security](SYSTEM_SECURITY.md) ships a Type=simple example with an absolute ExecStart path, a locked user and journal capture of stderr. The build does not enable that unit.

For ADCS, configure certificate and key paths readable by the service user. The hub can use the separately configured [TLS renewal service](TLS_AUTO_RENEWAL.md). Apache2 is optional for the local examples. The public Stage IV gateway runs separately with Apache2, Node.js, and MariaDB. Its approved Ubuntu endpoint uses port 7178, and the historical Debian endpoint uses port 7278. The hub's MariaDB connection is optional for local evaluation. [ADCS TLS](ADCS_TLS.md) · [Stage IV operations](STAGE_IV_DEDICATED_SERVICE.md) · [Database](DATABASE.md) · [Configuration](CONFIGURATION.md)

For explicit file settings, copy the [example](../../config/dc24h.ini.example), adjust paths and run `./build/dc24h --config config/dc24h.ini --check-config` before normal startup with the same `--config`. Local INI files are ignored by Git.

For the installed static HTTPS template, certificate paths, local access policy and explicit Apache activation, see [APACHE2_HTTPS.md](APACHE2_HTTPS.md). The reverse-proxy example is installed beside it; see [APACHE2_PROXY.md](APACHE2_PROXY.md). Both are always installed under `etc/dc24h`; no certificate, site or service is activated by CMake.
