# Windows Server 2019, 2022 and 2025 x64

Build 96 targets Windows Server 2019, 2022 and 2025 x64. The native hub shares C++20 ADC login, Tiger/192, accounts, chat, search, transfers, bans, quotas, SQL migrations and OpenSSL policy with Linux. Windows uses Winsock and IOCP for connections and memory BIOs for TLS over 64-bit socket handles. [Windows CI coverage](GITHUB_CI.md#windows-server-2019--qemukvm-qualification)

The Windows profile supports native hub and WebAdmin services, offline backup and recovery, and deployment of renewed ADCS certificates. Stage IV supports account and ban management, live moderation and configuration, and host maintenance. Private Remote WebAdmin supports TOTP and WebAuthn with NTFS-backed state. [Stage IV service setup](STAGE_IV_DEDICATED_SERVICE.md) · [Remote WebAdmin setup](REMOTE_GATEWAY.md)

### Differences between Windows Server releases

Builds 17763 (2019), 20348 (2022) and 26100 (2025) share the same [package profile](../../packaging/windows/profile.json). The package variant and configuration determine which hub features are available. Choose the MariaDB Connector/C package for SQL, accounts and database-backed administration on all three systems.

- The hub uses OpenSSL 3 or later for ADCS with TLS 1.2 and TLS 1.3. [Windows Schannel](https://learn.microsoft.com/en-us/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp-) supports TLS 1.3 starting with Windows Server 2022. ADCS needs no changes to Schannel settings on Server 2019. Check the TLS library of any external HTTPS proxy in front of WebAdmin separately.
- The Build 95 installer supported only 2022 and 2025. Start new installations on 2019 with Build 96. The 2019 upgrade test starts the service from verified Build 95 files and exercises the Build 96 installer for upgrade and rollback.

## Build from one checkout

Use Node.js 24 and PowerShell 7.4 or newer. From the repository root build the React/TypeScript panel and the local Node adapter.

```powershell
npm --prefix webadmin ci --no-audit --no-fund
npm --prefix webadmin run build
npm --prefix webadmin run build:windows
npm --prefix webadmin run build:windows-stage4
npm --prefix webadmin run build:windows-remote
npm --prefix webadmin run build:stage4:ui
```

In an up-to-date MSYS2 UCRT64 shell run the following commands. Use a separate directory for each toolchain. The [Windows workflow](../../.github/workflows/windows.yml) also runs the two dependency-free C++20 tests in `cmake/portable` with MSVC.

```sh
pacman -S --needed mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,libgcrypt,libutf8proc,openssl,libmariadbclient,nlohmann-json,curl,libmaxminddb,libarchive,zlib}
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-win --parallel 4
ctest --test-dir build-win --output-on-failure --no-tests=error
./build-win/dc24h.exe --version
./build-win/dc24h.exe
```

The default console listens on `127.0.0.1:1511` for ADC. Stop with Ctrl+C. A separate build with `-DDC24H_ENABLE_DATABASE=OFF` rejects any database configuration. Package the same revision in PowerShell, adjusting the MSYS2 bin directory if necessary.

```powershell
./packaging/windows/package.ps1 -Build build-win -Runtime C:\msys64\ucrt64\bin -Destination build-package
./build-package/install.ps1 -VerifyOnly
```

## Logs

Set `[logging]` options in the console INI or in the managed service's `protocol_file`. Create a dedicated log directory on local NTFS with access for SYSTEM, Administrators and the account running the hub. For the managed service, grant `NT SERVICE\dc24h` Modify rights on that directory and its log files. Relative paths resolve from the INI's directory.

```ini
[logging]
level = info
file = logs/dc24h.log
connection_json_file = logs/connections.jsonl
connections = on
chat = on
```

Each log rotates at 16 MiB and retains one `.1` file. Apply the same retention and access controls to the rotated files, which can include connection metadata.

## Install and update

Use a trusted ZIP from the intended commit. The SHA-256 inventory detects changes within the package. Verify the source separately before running scripts as administrator. Extract to a new directory. In elevated PowerShell run `./install.ps1` from that directory. The script installs the `dc24h` service under `NT SERVICE\dc24h`, starts it and checks the reported version through the private pipe.

- `%ProgramFiles%\dc24h` holds the EXE, dependent DLLs, WebAdmin, SQL catalog, translations and [profile](../../packaging/windows/profile.json).
- `%ProgramData%\dc24h` holds `dc24h.json`, `api.token` and the installed inventory. Keep private files on a local drive with one link, no reparse points, and access confined to SYSTEM, Administrators and the service. When adding a secret to this directory, inherit its ACL and use `icacls.exe <file> /setowner *S-1-5-32-544` in elevated PowerShell.
- Start the panel with `node "$env:ProgramFiles\dc24h\webadmin\windows-local.mjs"` from an authorized account. Open `http://127.0.0.1:5173/` to view telemetry and the user directory. If you change `api_token_file` in the hub configuration, set `DC24H_API_TOKEN_FILE` to the same token's absolute path before starting the panel. Other local users may reach the read-only HTTP adapter. Use a trusted host. The native bridge authenticates the pipe peer and verifies the response. The token stays outside the web root and the browser.

Back up data and private files before an update. Close the local panel, extract the new package and run its installer. The Build 96 installer supports upgrades from Build 95 with matching migration levels. The installer verifies both inventories, waits for the service process to stop, swaps directories and checks the new hub through the configured token. After a successful check it restores the prior service state. A failed startup or status check restores the former directory and restarts a previously running service. Compatible updates leave SQL, secrets, ACLs and operator settings in place. Cross-platform upgrades and automatic schema changes are unsupported.

The installer serializes installation, upgrades and backup operations. After an unexpected termination, inspect the service, program directories and inventory before retrying. Rebuild the ZIP and inventory for every corrected Build 96 revision, including the EXE, DLLs and `windows-local.mjs` adapter. The migration levels are 15 for the hub and 11 for WebAdmin.

Run `./install.ps1 -UpgradePlan` from the candidate package to inspect the installed and candidate versions, migration levels, service states and payload changes before the upgrade rehearsal.

### First installation with MariaDB and Stage IV

Use the MariaDB-enabled package, Node.js 24 at `%ProgramFiles%\nodejs\node.exe` and a running MariaDB instance on loopback. Copy [setup.example.json](../../packaging/windows/setup.example.json) into a private NTFS directory as `setup.json`. Keep the referenced files in that directory and restrict access to the installer account, SYSTEM and Administrators. Select a new database name and three unused SQL service users. The MariaDB administrator needs permission to create the schema, users and grants.

- Use the [INI example](../../packaging/windows/dc24h.ini.example) for ADC and ADCS listeners and hub policies. Put the ADCS certificate chain and key in the PEM files named in `setup.json`. The installer writes database, authentication and TLS paths into the managed JSON.
- Use the [Stage IV runtime example](../../packaging/windows/stage4-runtime.example.json) for the public origin, SMTP and the loopback proxy's mutual TLS. Set `activation` to `OWNER_WEBADMIN_PUBLIC_ACTIVATION_GO`. The installer generates SQL credentials, the runtime key and private service tokens.
- Supply a mailbox and password for the WebAdmin Owner. Supply the ADC client's CID, nickname, account password and separate ADCS password for the Hub Owner. The installer reports the WebAdmin Owner account ID after activation.

```powershell
.\install.ps1 -Configuration C:\Private\setup.json -CheckConfiguration
.\install.ps1 -Configuration C:\Private\setup.json
```

The first command validates the hub and Stage IV configuration files. The second applies both migration catalogs, provisions the Owners, and starts the hub, account, gateway and maintenance services. The Stage IV services use delayed automatic startup. When activation fails, the installer removes the services, schema and SQL users created by that attempt. Connect the public HTTPS front end to the Stage IV loopback gateway as described in [Stage IV dedicated service](STAGE_IV_DEDICATED_SERVICE.md).

## Local WebAdmin administration

Use the database-enabled package, a hub database at native migration 15 and an active local hub account with the appropriate administrative role and its WebAdmin password. Local access operates without Stage IV email enrollment, SMTP or a public endpoint. The adapter uses the existing hub database, role permissions, short-lived browser grants and administrative audit history.

In a private directory on local NTFS outside the WebAdmin directory, prepare a maintenance INI for the installed hub database. Configure `[database]` as in the [Windows INI example](../../packaging/windows/dc24h.ini.example) and use a dedicated SQL account with privileges for the necessary account, ban, audit and maintenance operations. Leave ADC authentication disabled in the maintenance INI. Generate `local.token` from 32 random bytes encoded as 64 hexadecimal characters. Create `local-webadmin.json` with the token's absolute `tokenFile` path and `tls.certificate` and `tls.key` as PEM strings. Use a chain trusted by the local browser with `DNS:localhost` in its subject alternative names and the matching private key. Restrict the INI, token, SQL password and runtime JSON to the operator, SYSTEM and Administrators.

Start the native account authority and the adapter in separate elevated PowerShell windows under the same Windows account. Wait for the authority to report readiness before starting the adapter.

```powershell
& "$env:ProgramFiles\dc24h\bin\dc24h-account-admin.exe" --config C:\Private\local-maintenance.ini `
  --local-serving --local-token C:\Private\local.token --enable-local-host
```

```powershell
$env:DC24H_LOCAL_ADMIN_CONFIG = 'C:\Private\local-webadmin.json'
& "$env:ProgramFiles\nodejs\node.exe" "$env:ProgramFiles\dc24h\webadmin\windows-local.mjs"
```

Open `https://localhost:5173/`. In **Admin Core**, enter the active account ID and WebAdmin password. The panel offers account and ban management, administrative history, the startup configuration editor and SCM actions for the installed `dc24h` service according to your role. The editor supports four startup settings in the JSON profile or its separate INI policy. Close both console processes at the end of the maintenance window.

If the hub uses a custom status token, set `DC24H_API_TOKEN_FILE` as for the read-only adapter. Run one panel at a time because both modes use port 5173. For the private Remote WebAdmin with TOTP and WebAuthn, see [Remote WebAdmin](REMOTE_GATEWAY.md).

## Backup and recovery rehearsal

The installed `maintenance/backup.ps1` copies the managed ProgramData files and optionally dumps the configured local MariaDB schema. It writes the resulting backup and its SHA-256 inventory to `%ProgramData%\dc24h-backups`, which is accessible to SYSTEM and Administrators. Keep a protected copy of the exact release ZIP and backup off the host. The backup contains private keys, credentials and account data.

From elevated PowerShell, stop `dc24h`, the installed `dc24h-stage4`, `dc24h-webadmin`, `dc24h-maintenance` and `dc24h-remote` services if present, and other database writers. Keep the hub's referenced configuration files inside `%ProgramData%\dc24h` and use relative paths within `dc24h.json`. For a database-enabled hub, supply the absolute path to the trusted MariaDB client directory. The operation needs permission to read the entire schema, including views, routines, triggers and events. Set `-SqlUser` and `-SqlPasswordFile` together when the hub account lacks those permissions. For a database-free hub, omit the MariaDB options.

A managed Stage IV installation adds the authority INI and SQL password, the gateway runtime JSON and the shared account token. The backup also includes provisioned live-control and maintenance credentials, staged PEM and configuration history under `dc24h-maintenance`, and the initialized Remote WebAdmin runtime, account token, catalogs and enabled incident journal. The restore stages the companion files under `.stage4-state` and keeps hub tokens with the hub configuration. Restore matching runtime files, databases, tokens and catalogs together, then reapply the service-specific NTFS ACLs and validate the absolute paths before starting services. Back up the reverse-proxy configuration and the win-acme client configuration and scheduled tasks through their own tools.

When the managed Apache profile is enabled, stop `dc24h-public-proxy` for the backup. Its active certificate and key are recovered under `.stage4-state/public-proxy`.

```powershell
$backup = Join-Path $env:ProgramFiles 'dc24h\maintenance\backup.ps1'
$mariaDbBin = 'C:\Program Files\MariaDB 11.4\bin'
Stop-Service dc24h
& $backup -Action Create -Name before-upgrade -MariaDbBin $mariaDbBin
& $backup -Action Verify -Name before-upgrade
```

Prepare an isolated local MariaDB instance on a separate port for a rehearsal. Pre-create an empty schema with the saved name, character set and collation, provision a dedicated restore account, and disable its event scheduler. Use an account with enough privileges to inspect the whole schema and import the dump.

```powershell
& $backup -Action Restore -Name before-upgrade -RestoreName rehearsed-state `
  -RestorePort 3310 -MariaDbBin $mariaDbBin `
  -SqlUser recovery -SqlPasswordFile 'C:\ProgramData\dc24h-backups\recovery.password'
```

The command stages recovered files in a new protected directory and verifies the restored SQL migration ledger. In a recovery window, pair the recovered state with the exact archived release and the restored database. Verify the configured account grants and NTFS access for `NT SERVICE\dc24h` before starting the service. If SQL import fails, inspect or recreate the disposable target before retrying.

## Deploy renewed ADCS certificates

Use the installed `maintenance/deploy-certificate.ps1` with an already configured ADCS listener. Keep the configured certificate, key and token in the protected ProgramData tree. The renewal client can export a PEM leaf and chain and a matching unencrypted PEM key into a separate directory restricted to SYSTEM and Administrators. The hook checks the validity interval and DNS/IP identities, replaces the configured pair, and requests an authenticated reload. Subsequent ADCS sessions use the new certificate. Existing sessions continue on their original TLS context.

```powershell
$deploy = Join-Path $env:ProgramFiles 'dc24h\maintenance\deploy-certificate.ps1'
& $deploy -CertificatePem 'C:\ProgramData\dc24h-acme\hub-chain.pem' `
  -PrivateKeyPem 'C:\ProgramData\dc24h-acme\hub-key.pem'
```

For scheduled renewal with win-acme, select its PEM files store with the protected export directory. Set the Script installation step to start the installed PowerShell 7 `pwsh.exe` with `-NoProfile -File`, the hook path, and the two PEM paths from the example. Run the renewal task from an account authorized for the installed hub and those files. [win-acme PEM files](https://www.win-acme.com/reference/plugins/store/pemfiles) · [win-acme Script plugin](https://www.win-acme.com/reference/plugins/installation/script)

If the hub refuses the new pair, the hook restores the former files and reloads a running service. If deployment is interrupted, use `& $deploy -Recover` to restore the saved pair before proceeding. Inspect the `.tls-deploy-pending` directory and the service if recovery reports a failure.

## GeoLite2 location data

Run the installed `dc24h-maxmind.exe` from elevated PowerShell. It verifies and publishes the three GeoLite2 editions as a set beneath `%ProgramData%\dc24h\maxminddb`. New ADC and ADCS sessions use the selected set for country and city labels without a hub restart. An installation with an empty catalog continues to accept sessions without location labels.

```powershell
$geoip = Join-Path $env:ProgramFiles 'dc24h\bin\dc24h-maxmind.exe'
& $geoip install 'C:\GeoIP\GeoLite2-ASN.tar.gz' 'C:\GeoIP\GeoLite2-City.tar.gz' 'C:\GeoIP\GeoLite2-Country.tar.gz'
& $geoip status
```

For recurring updates, supply the MaxMind account ID and an administrator-only file containing its license key. The updater verifies HTTPS and uses the same restricted download and archive handling as the Linux updater. Schedule `dc24h-maxmind.exe check` through Windows Task Scheduler under an authorized administrative account. `disable` removes the automatic configuration while keeping the selected databases.

```powershell
& $geoip configure 123456 'C:\ProgramData\dc24h-backups\maxmind.license'
& $geoip check
```

## Manage the Windows host from Stage IV

Provision Stage IV with `install-stage4.ps1 -EnableMaintenance` and start `dc24h-maintenance` along with the Stage IV account and WebAdmin services. The maintenance service reads the current Stage IV session through the account authority. Administrators can review settings and service state. The Owner can start, stop and restart the hub, validate and save the connection cap, idle timeout, log level and language, restore the previous settings revision, deploy TLS certificate sources and manage GeoLite2. The JSON and managed INI profiles apply saved startup settings after a restart.

The Audit view records the Owner's requests for hub service changes, startup configuration writes and restores, certificate changes and renewal task changes. An interrupted operation can retain a started record until the operator verifies its outcome. The audit credential is available to the account authority and maintenance service.

The browser can upload the three matching GeoLite2 archives or configure recurring MaxMind downloads. The maintenance service checks for due updates and keeps the license file accessible to SYSTEM and Administrators. To use the browser scheduler, keep `dc24h-maintenance` running.

In the certificate sources view, a custom Windows bundle uses `certificate.pem` and `key.pem` in the displayed staging directory's `custom` subdirectory. A selection such as `/windows-acme/example.org` reads the same filenames under `acme\example.org` for that target. Create those directories and files with access for SYSTEM and Administrators. Choose a replacement PEM with the same DNS and IP names. WebAdmin HTTPS manages the loopback mutual TLS certificate by default and manages the public leaf when the Apache profile below is active.

When managing the loopback certificate, maintenance validates the replacement with the installed Node.js TLS runtime before writing the gateway configuration.

To expose win-acme controls in Stage IV, provision the Task Scheduler task `\dc24h\ADCS renewal` as SYSTEM. Use a single action with `%ProgramFiles%\win-acme\wacs.exe` and the argument `--renew`, and configure the win-acme PEM deployment hook described above. Keep the scheduler's configuration and exports under private administrative ACLs. Administrators and the Owner can check readiness. The Owner can enable, disable or request a run of the task. Refresh the panel after the task finishes to see its result and the last confirmed ADCS reload.

Provisioning both `-EnableMaintenance` and `-EnableHubControl` also enables the ADC Owner's certificate and renewal commands. The account service rechecks the enrolled ADC Owner and uses its dedicated maintenance token to submit those commands.

### Managed public HTTPS with Apache

1. Install Apache 2.4 at `%ProgramFiles%\Apache24` and register it with `httpd.exe -k install -n dc24h-public-proxy`. Set the service to run as `NT SERVICE\dc24h-public-proxy`. Give SYSTEM and Administrators control of the Apache installation and give the proxy account read and execute access. Direct its logs to a separate directory writable by that account. The installed SCM executable command uses the fixed `httpd.exe -k runservice` entry. [Apache on Windows](https://httpd.apache.org/docs/2.4/platform/windows.html)
2. Configure the vhost for the same hostname and port as the Stage IV public `origin`, including a loopback listener on that port. In the vhost set `SSLCertificateFile` and `SSLCertificateKeyFile` to `certificate.pem` and `key.pem` under `%ProgramData%\dc24h-public-proxy`. Give the proxy account read and execute access to that directory and read access to both PEM files. Keep administrative control of the directory and files with SYSTEM and Administrators. Configure the upstream mutual TLS and Stage IV route rules separately. Test and start the vhost with the initial public certificate. [Windows Stage IV proxy configuration](STAGE_IV_DEDICATED_SERVICE.md)
3. In the private `%ProgramData%\dc24h-maintenance` directory, save `public-proxy.json` with `{"schema":1,"profile":"apache24"}` and restrict it to SYSTEM and Administrators. The WebAdmin HTTPS view now selects the public source from `certificates\public-webadmin`. The maintainer checks the Apache configuration, reloads the service and verifies the fingerprint on the local TLS connection with the public hostname. It restores and verifies the former pair if activation fails.
4. Configure the public Apache PEM renewal in win-acme to call `maintenance\deploy-public-certificate.ps1 -CertificatePem FILE -PrivateKeyPem FILE`. If a deployment was interrupted, invoke the same script with `-Recover`. The public proxy certificate and the gateway's loopback mutual TLS trust files have distinct lifecycles.

## Configuration

Specify `--config FILE` at most once in console mode. Use distinct files for tokens, the ADC authentication key and the database password. Copy the packaged `dc24h.ini.example` to a UTF-8 `dc24h.ini` for INI mode. Run `dc24h.exe --config dc24h.ini --check-config` before startup. The managed service starts with [dc24h.example.json](../../packaging/windows/dc24h.example.json). Relative paths resolve from the configuration directory. Run `Restart-Service dc24h` after changing service settings.

- To use INI protocol policy in the managed service, add `"protocol_file": "hub-policy.ini"` to the JSON. Move `address`, `adc_port`, `adcs_port`, `max_connections`, `hub_name` and `tls_timeout_seconds` to the corresponding INI sections. Repeat `listen` or `adcs_listen` for simultaneous IPv4 and IPv6. Keep the TLS paths, private API token and MariaDB credentials in JSON. Put the INI and its referenced files under `%ProgramData%\dc24h` to include them in the backup.
- INI settings cover user and share limits, MOTD, chat, search, transfer and role policies and Hublist registration. The hub reads separate profile and Hublist files at startup. Restart the hub to apply edits to those files.
- Use `dc24h-service-controller.exe status|start|stop|restart` to manage the installed service with the caller's SCM permissions. `dc24h-owner.exe` provisions the Owner and enrolls ADC credentials. Use a separate INI with `[database]` pointing to the local hub database and ADC authentication disabled. [Owner CLI](ADMIN_CORE.md)
- The console accepts the shared listener, user-limit, timeout and logging overrides from `--help`. Use `--show-configuration` for the public startup policy and `--check-config` to check the configuration, profile and TLS files before starting the hub.
- Use `dc24h.exe --config FILE --backup-database FILE` and `--restore-database FILE` for the shared native hub database format. Write to a private NTFS directory and restore into a prepared empty hub database. The managed `backup.ps1` workflow also saves the dependent Stage IV and Remote WebAdmin state.
- Set `address` to an IPv4 or IPv6 literal. Set `adc_port` to zero for TLS only. For ADCS set a distinct positive `adcs_port`, `certificate` to a PEM server chain, and `private_key` to its protected PEM key. Keep at least one listener. The default TLS handshake timeout is 10 seconds.
- Console mode can omit `api_token_file`. The installed profile needs the generated 64-hex-character token for its health check. Test it with `dc24h.exe --status PATH_TO_TOKEN`.
- For local MariaDB add a `database` object with `name`, `user`, `port`, and `password_file`. Use a TLS-capable server such as the tested MariaDB 11.4.14. For a new empty hub database, stop the hub and run `dc24h.exe --config FILE --migrate` with migration privileges. The `--migrate-database` command is an alias for `--migrate`. Use `--check-database` to test connectivity and `--database-status` to inspect the schema version, pending migrations and dirty flag. Normal startup requires clean hub schema 15. WebAdmin migration 11 remains the Stage IV compatibility marker. Windows status does not need the Stage IV database.
- For registered accounts add `account_key_file` to `database` and enable ADCS. Use the existing protected 64-character lowercase hex key matching the enrolled credentials. Account and ban snapshots refresh on a SQL worker. A failed account refresh suspends registered access until revalidation.
