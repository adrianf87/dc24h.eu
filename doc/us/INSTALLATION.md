# Debian / Ubuntu installation

[Windows Server 2022 and 2025 x64 — installation and upgrade](WINDOWS.md)

For an existing installation with the same record and settings, see the experimental [offline upgrade mode](SERVER_UPGRADE.md). Do not substitute destructive reset for upgrade.

## Build the installer

Run these commands from the reviewed checkout. This builds the C++20 installer and its Stage IV helper before the full server build.

```sh
sudo apt-get update
sudo apt-get install git build-essential cmake libssl-dev libcurl4-openssl-dev libutf8proc-dev nlohmann-json3-dev iproute2
cmake -S src/operations/installer -B build-installer -DCMAKE_BUILD_TYPE=Release
cmake --build build-installer --parallel --target dc24h-install
```

### Debian 11 amd64

Use the Bullseye profile in a Debian 11 VM. Configure the signed Bullseye
packages and the final archived `bullseye-security` suite first. Debian 11
LTS ended in August 2026. [Debian Bullseye release information](https://www.debian.org/releases/bullseye/)

In the VM's APT sources, use this entry for the archived security suite.

```text
deb [check-valid-until=no signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://archive.debian.org/debian-security bullseye-security main
```

```sh
sudo bash scripts/install-bullseye-toolchain.sh
sudo apt-get install libcurl4-openssl-dev libutf8proc-dev iproute2
export PATH="/opt/dc24h-bullseye/bin:$PATH"
export CMAKE_TOOLCHAIN_FILE=/opt/dc24h-bullseye/share/dc24h/cmake/bullseye.cmake
cmake -S src/operations/installer -B build-installer -DCMAKE_BUILD_TYPE=Release
cmake --build build-installer --parallel "$(nproc)" --target dc24h-install
```

The terminal installer, browser wizard and offline upgrader select this
root-owned toolchain on Debian 11. Keep the profile under `/opt/dc24h-bullseye`
available to the installed hub and installer. Debian's libcurl and MariaDB
Connector/C keep their packaged dependencies. See the [CI coverage](GITHUB_CI.md#debian-11-bullseye).

## Browser installer

Install Apache2 and MariaDB before running the wizard on Debian or Ubuntu with systemd. Have Node.js 24 LTS with npm, and create the database and a SQL account with privileges on that database's tables and procedures.

```sh
sudo ./build-installer/dc24h-install
```

Choose `1` for HTTPS or `2` for HTTP. HTTPS is the default. For HTTPS, select a custom certificate or Let's Encrypt and enter the WebAdmin domain and certificate directory. The Let's Encrypt default is `/etc/letsencrypt/live/<domain>` with `fullchain.pem` and `privkey.pem`. A custom directory can contain `cert.pem` or `fullchain.pem` and `privkey.pem`. The certificate must list the domain in a DNS SAN and be trusted by the browser.

Open the printed Apache URL and enter the setup code from the terminal. The temporary wizard has its own port. Use `--setup-port PORT` when the firewall requires a fixed port. Both the wizard and the installed WebAdmin use the selected protocol. HTTP transmits setup and login details without encryption.

- For a new installation, enter the database host, port, name, username and password. WebAdmin requires an email address and SMTP settings for its sign-in codes.
- The browser installer creates one shared Owner account for the hub and WebAdmin. Choose one username, separate passwords for WebAdmin and ADCS, and an email address for login codes. The hub verifies the client's PID and CID and keeps the CID in the live session. WebAdmin requires an email code for each login, including the first one. Terminal and configuration-file modes support separate Owner accounts.
- Keep the domains, set one domain for both services or enter separate domains. Choose the certificate source and directory independently for ADCS and WebAdmin HTTPS. In automatic mode, when no suitable hub certificate is available, the installer creates a self-signed ADCS certificate and prints the connection URL with its pin.
- For a new installation, enter the name that ADC and ADCS clients should display. Leave the home field blank to derive the directory from that name or enter an absolute path.
- For an upgrade, choose a target release and whether to upgrade the current database, copy data to a different empty database, or use an empty database without old data. Enter the old database details for the backup when using a different database. Data-preserving upgrades retain accounts and mail settings, including previously separate Owner accounts (no automatic merging). An empty deployment prompts for one new shared Owner account.

Upgrades check the existing installation record and inventory, then save the old database and managed files under `/var/backups/dc24h/`. The browser upgrade supports the dedicated dc24h InnoDB schema with shipped procedures. To offer another trusted checkout with a release manifest, pass `--release-source DIRECTORY`.

Build `dc24h-install-support` before generating a manifest. For a version bump, add the schema changes under `database/migrations/` or `database/stage4/` and update the installed file inventory in `src/operations/installer/stage4.cpp` if needed. Run `./build-installer/dc24h-install-support upgrade-manifest --source . --from-version VERSION` to write the release manifest. Repeat `--from-version` for every supported source version.

## Installing the ADC/ADCS hub and WebAdmin

Run the installer from a reviewed checkout on a fresh Debian or Ubuntu systemd host.
Follow the [migration and rollback guide](REBRAND_MIGRATION.md) for existing installations. Preparation is for controlled testing, not production approval.

```sh
# Interactive terminal installation:
sudo ./build-installer/dc24h-install --terminal

# Non-interactive installation from a private config file (recommended):
sudo install -m 600 -o root -g root config/install-dc24h.conf.example /root/install-dc24h.conf
# Edit /root/install-dc24h.conf, then validate before installing:
sudoedit /root/install-dc24h.conf
sudo ./build-installer/dc24h-install --config /root/install-dc24h.conf --check-config
sudo ./build-installer/dc24h-install --config /root/install-dc24h.conf
```

Copy the [configuration template](../../config/install-dc24h.conf.example) only to a new private file; do not overwrite existing credentials. Use UTF-8 literal KEY=value lines (no shell expansion or surrounding quotes); blank lines and lines beginning with # are allowed. Unknown/duplicate keys, symlinks, non-regular files and files over 64 KiB are rejected. The root-owned file is tightened to mode 0600 if necessary. Never commit it. Install Git and iproute2 for release identification and automatic interface detection. The check-config mode validates settings, Node 24, release metadata and endpoint collisions, without installing packages, building the server, resetting or connecting to SQL/SMTP. It may tighten config permissions to 0600; full TLS/listener and external service checks remain separate.

- By default, WebAdmin and the hub bind to the server's **WAN** IPv4 interface. Setting `WEBADMIN_BIND_IPV4` or `HUB_BIND_IPV4` to `auto`, `wan` or `0.0.0.0`, or leaving them blank, selects the interface IPv4 automatically. The installer prefers the public IPv4 when assigned directly to the host, or the default-route interface IPv4 behind NAT. An empty `HUB_BIND_IPV4` with `HUB_REUSE_WEBADMIN=true` inherits the WebAdmin bind. Behind NAT set the public IPv4 separately.
- `HUB_BIND_IPV6=auto` also binds the hub to a stable IPv6 address on an up interface when available. You can enter an assigned IPv6 address without brackets, `::` for all IPv6 interfaces, or `none` for IPv4 only. ADC and ADCS use their configured TCP ports on both families. Point the hub domain's AAAA record at the IPv6 address and allow the hub ports in the IPv6 firewall.
- When using `--config`, every setting and password (`MARIADB_HUB_PASSWORD`, `WEBADMIN_OWNER_PASSWORD`, `HUB_OWNER_PASSWORD`, `SMTP_PASSWORD`, and optional `MARIADB_ROOT_PASSWORD`) is provided explicitly in the configuration file (no automatic password generation). Both Owner passwords must have at least 15 characters, the hub SQL password 20, and the existing SMTP password 12; these four must differ and have at least eight distinct characters, no surrounding whitespace or placeholder values. Blank or auto Owner/hub SQL passwords are rejected. Optionally set CREDENTIALS_OUTPUT_FILE to an absolute .txt path for a root:root 0600 summary. It contains plaintext Owner and hub SQL passwords, but not SMTP or database-administrator passwords; leave empty to skip. Protect it as a secret.
- SMTP defaults to direct **SSL/TLS on port `465`** (`SMTP_SSL=true`, `msmtp` `tls_starttls off`). Set `SMTP_SSL=false` for STARTTLS; leave `SMTP_PORT` blank to select 587 automatically or set the provider's actual port. Conflicting `SMTP_SSL` and legacy `SMTP_STARTTLS` values are rejected.

- Prepare a verified Node.js 24 LTS distribution with npm. The default location is `/opt/node24-release`. See the [Stage IV operations guide](STAGE_IV_DEDICATED_SERVICE.md) for release verification.
- Set `WEBADMIN_HTTPS=false` to use HTTP. HTTPS is the default and uses the WebAdmin certificate and key. ADCS uses its own certificate and key and can share the WebAdmin certificate when HTTPS is enabled and the domains match. Enter the server's local interface IPv4 when NAT forwards traffic from the public IPv4.
- Configure the TCP ports with `WEBADMIN_PORT` (default `7178` for HTTPS and `80` for HTTP), `HUB_PORT` (ADCS, default `1512`) and `HUB_ADC_PORT` (ADC, default `1511`). If `HUB_ADC_PORT` is omitted, the installer selects the first of `1511`, `1512` and `1513` outside the configured WebAdmin and ADCS ports. Set `HUB_ADC_PORT=none` for an ADCS-only hub. WebAdmin uses the standard Apache listeners on ports `443` for HTTPS and `80` for HTTP.
- When resuming or upgrading an installation with an older record, the installer can add the selected ADC port and IPv6 address alongside the existing endpoints.
- Supply the MariaDB connection parameters: host (`127.0.0.1` for local or a hostname/IPv4 for an existing server), TCP port (`3306` by default), Unix socket (`/run/mysqld/mysqld.sock` for local socket auth, or `none` to use TCP `host:port`), database name and dedicated hub login (up to 27 lowercase letters, digits, and underscores, beginning with a letter; may be a new or already pre-created database/account), plus the MariaDB administrator login and password (press Enter for local root socket authentication). The hub, WebAdmin and the WebAdmin account service use distinct SQL accounts in the same database.
- If the selected database already exists and contains tables or routines from another installation, the installer can (after interactive confirmation or explicit MARIADB_RESET_EXISTING=true in config mode) create a root-only SQL backup under `/var/backups/dc24h/` via `mariadb-dump`, optionally export (MARIADB_IMPORT_EXISTING_USERS=true) existing non-owner `dc24h` users (accounts, password verifiers, verified emails, hub identities and bans), completely wipe all old tables/views/routines/events from that database, recreate the fresh schema, and import the exported users into the new tables (skipping an account only when the exact name bytes already exist, including a conflict with the newly created WebAdmin Owner or Hub Owner; imported hub identities must re-enroll ADC passwords under the new hub key).
- During installation, the installer records the software release of the checkout, hub and WebAdmin versions, the versioned database schema label (`dc24h_schema_versions`), and every file copied or generated on the host (`dc24h_installed_files` linked to `dc24h_installed_releases`, with SHA-256 digests for non-secret files and redacted hashes for secrets) in MariaDB so future upgrades can inspect installed versions, schema history and file locations.
- Choose separate **WebAdmin Owner** and **Hub Owner** accounts with passwords of at least 15 characters. Set the WebAdmin email address for enrollment and login codes. To enroll the Hub Owner at installation, supply the client's 39-character ADC CID ending in `A`, `I`, `Q` or `Y` and a separate ADCS password of at least 15 characters. In a config file, use `HUB_OWNER_CID`, `HUB_OWNER_PASSWORD` for the account proof and `HUB_OWNER_ADC_PASSWORD` for ADCS. The installer seals the ADCS password with `hub/state/adc.key`. A blank CID defers enrollment.
- The installer lowercases the Owner email address and offers `admin@dc24h.eu` by default. Use an authenticated SMTP account authorized to send from the configured address. The terminal hides password entry, checks for distinct passwords, and asks before installing missing packages and compiling.

### Public hub profile and home directory

Set the public name in the installer or use `HUB_NAME=Polska` in the configuration file. Use up to 64 UTF-8 bytes. The installer uses the domain if you leave the name blank. It derives the default directory from the public name, so `Polska` uses `/var/lib/dc24h.eu/polska` and `Europe North` uses `/var/lib/dc24h.eu/europe-north`. You can choose a different location or set `HUB_HOME=/srv/dc24h/my-hub`. Use an absolute path without spaces. Existing directories in the path must be real, root-owned, and searchable by both services.

To change the public name, description or topic in WebAdmin, open **Live hub**, click **Refresh**, and save the hub profile. ADC and ADCS clients receive the name and description in hub information and the topic as a hub message. The installation continues to use its original home.

The installer stores these settings in `hub/state/hub-profile.ini`. To edit the file directly while the service is stopped, retain the lines `name=`, `description=` and `topic=` in that order. Each description and topic can contain up to 256 UTF-8 bytes on one line. An empty value clears that field. Standalone configurations can set `name`, `description` and `topic` directly in the `[hub]` section of `dc24h.ini`.

| Path relative to the hub home | Contents |
| --- | --- |
| `hub/dc24h.ini` | ADC and ADCS configuration |
| `hub/motd` | Optional public message shown to clients after the welcome |
| `hub/state/` | Public hub profile, hub database credential, API token and ADC key |
| `ssl/hub/`, `ssl/webadmin/` | Separate certificate settings for ADCS and WebAdmin HTTPS |
| `webadmin/private/`, `webadmin/auth/`, `webadmin/mail/` | WebAdmin runtime configuration, account service configuration and SMTP settings |

Edit `hub/motd` as root and restart `dc24h.eu.service` to load it. Use UTF-8/NFC text up to 4096 bytes. Include any heading in the file. The hub preserves indentation, blank lines and the final line break. Remove or empty the file to hide the MOTD. Upgrades use the installation's recorded paths, including layouts from before Build 29. The installer copies an existing `hub/motd.txt` into `hub/motd` if needed.

### TLS certificates

Open **Settings → Certificate settings** to see each domain, selected source and directory. The Owner can change each source from an active WebAdmin session. For a custom certificate, place `fullchain.pem` and `privkey.pem` in `ssl/hub/staged/` or `ssl/webadmin/staged/` as root. Set the private key to mode `0600`. For Let's Encrypt, use the Certbot directory `/etc/letsencrypt/live/<lineage>`, for example `/etc/letsencrypt/live/panel.example.org-0001`. The hub and Apache read their respective `current/` directories. The selected Certbot files stay in the Certbot tree.

After saving a selection or renewing it with Certbot, restart `dc24h.eu.service` for ADCS and reload `apache2` for WebAdmin HTTPS as applicable. In terminal config mode the `HUB_TLS_FULLCHAIN` and `HUB_TLS_PRIVATE_KEY` settings can select a separate certificate even if both services use the same domain.

### Hub directories

Open **Settings → Hub directories** in WebAdmin. The Owner can enable the feature, set the public hub address and manage numbered registration entries with separate address and port fields. The entry limit starts at 5 and can be set from 1 through 50. The default interval is 21600 seconds. Set it to `0` to disable automatic registration. ADC PING replies have their own switch. [Hub commands](HUB_COMMANDS.md#numbered-hublist-entries)

An `adc://` or `adcs://` target negotiates ADPING and receives `HINF`. An `http://` or `https://` target receives `IINF` in a POST request. Use the provider's public registration URL. The default HTTP path is `/register`. The default ports are 1511 for ADC and ADCS, 80 for HTTP and 443 for HTTPS. ADCS and HTTPS registration verify the server certificate. WebAdmin shows the last outcome for each target. [ADC PING specification](https://adc.sourceforge.io/ADC-EXT.html#_ping_pinger_extension), [uhub HTTP registration format](https://www.uhub.org/doc/config.html)

The installer stores these settings in `hub/state/hublist.ini` and sets the public ADCS address chosen during installation. Standalone setups can use the sections in the example INI. Use either a space-separated `targets` list under `[hublist]` or numbered lines under `[hublist.entries]` such as `1 = adcs://registry.example.org 2501`. A `-` marks a missing address or port in a numbered entry. Name and description come from the hub profile. User counts and shared totals come from online sessions. Advertised capacity uses the effective configuration. Share, slot and hub-count limits are omitted when the hub has no corresponding limit. Availability, ratings and geolocation come from the directory.

### Resume or reset an interrupted installation

If preparation is interrupted, run the installer again with the same endpoints,
certificate paths, WebAdmin Owner login, Hub Owner login, database name, hub
login and socket. Re-enter the existing WebAdmin Owner email, hub SQL password
and Hub Owner ADC CID if those accounts were created.
Keep the root-only installation record `/etc/dc24h/installer.json` with the
matched private state and database backup. The record contains installation secrets, and a mismatched plan is reported rather than silently reused.

**Destructive reset, not an upgrade or rollback:** only for an aborted inactive installation, after verified backups of SQL and private state, use --reset-install or RESET_EXISTING_INSTALL=true. The installer refuses an enabled Stage IV Apache site, active checked units or unit drop-ins. Reset removes configuration, service state (including hub/WebAdmin private state), program files, units and the installation record; it is not just deletion of a JSON file. SQL reset is separate: MARIADB_RESET_EXISTING=false is the default and prevents clearing a foreign nonempty database in config mode. Either reset option can cause bootstrap to rotate an existing hub SQL password. Never use reset on a live installation or shared database.
Existing Owner accounts keep their passwords on retry. To enroll or re-enroll Hub Owner, pass the account proof with `--password-file` and the separate ADCS password with `--adc-password-file` to `dc24h-owner --hub-enroll-owner`. Changing the account password removes the ADC credential. Restart the hub after enrolling to load the new credential.

The Hub Owner account is active immediately on the hub (it has no WebAdmin mailbox and cannot sign in to WebAdmin), while the WebAdmin Owner account activates after the first email-code login in WebAdmin (and cannot be enrolled for hub ADC login). The Hub Owner credential is stored reversibly (AES-256-GCM, external key) so ADC GPA/PAS can verify it. Protect `hub/state/adc.key` and the database backup separately.

After preparation, check DNS, port ownership, TLS and SMTP delivery. The
[Stage IV operations guide](STAGE_IV_DEDICATED_SERVICE.md#start-smtp-qualification-and-https)
describes the SMTP probe. For a separately Owner-approved activation on the selected host, run
the following as root.

```sh
systemctl enable --now dc24h.eu.service
a2enmod ssl headers rewrite proxy proxy_http
a2ensite dc24h-stage4-webadmin
apache2ctl configtest && systemctl reload apache2
```

Use the printed `adc://` URL for guest access, `adcs://` for TLS and registered
accounts, and the selected HTTP or HTTPS address for WebAdmin. Keep MariaDB, the WebAdmin loopback backend, and the
hub's Unix API private. Manage DNS, NAT, firewall and certificate renewal
through the host's deployment procedures.

### First sign-in after installation

Run the checks on the test installation after activation. Use the URLs printed
for the installed services and record the source SHA and client version with
the result.

1. Check that `systemctl is-active dc24h.eu.service` reports `active`.
2. If ADC is enabled, connect to the printed `adc://` URL with a fresh guest
   nickname. Confirm that the client shows the expected hub name and user list.
3. Open the printed `adcs://` URL and check certificate trust or the pin printed
   by the installer. Sign in with the Hub Owner nickname and its separate ADCS
   password. In terminal and config modes, complete Hub Owner enrollment first
   if you left its CID blank. The browser wizard uses the shared Owner name and
   the ADCS password set for it. [Enrollment](ADC_AUTHENTICATION.md#provisioning-and-startup)
4. Open the installed WebAdmin URL. Enter the WebAdmin Owner username and
   password, then complete the email-code challenge. Confirm that the account
   page opens after sign-in. [WebAdmin](WEBADMIN.md)

## Build for local evaluation

Build 0.9.20-rc.2+build.96 for local evaluation and start it on a loopback listener.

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
sudo apt-get install build-essential cmake git libutf8proc-dev libgcrypt20-dev libssl-dev libcurl4-openssl-dev libmaxminddb-dev libarchive-dev zlib1g-dev openssl ncdc libmariadb-dev nlohmann-json3-dev libexpat1-dev libzip-dev pkg-config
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


### SMTP sender and browser upgrades

The Owner mailbox receives login codes; it is not the default SMTP sender. A blank sender defaults to the SMTP login if it is an email address. For a non-email login, specify a provider-authorized sender explicitly. The installer sends a test message to the sender before activating new or replaced SMTP settings; submission failure aborts deployment. Account-preserving upgrades can retain SMTP or replace and test it without changing the Owner password or mailbox. Older selected releases may not support replacement. WebAdmin reports sanitized mailer process status in `journalctl -u dc24h.eu.service`, without credentials or raw SMTP replies.
