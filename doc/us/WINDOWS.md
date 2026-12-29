# Windows Server 2022 and 2025 x64

Build 92 introduces an experimental Windows profile. The native hub shares C++20 ADC login, Tiger/192, accounts, chat, search, transfers, bans, quotas, SQL migrations and OpenSSL policy with Linux. Winsock and an IOCP loop own the Windows connections. TLS uses memory BIOs so a 64-bit socket never passes through an integer file descriptor. The Linux service keeps its epoll reactor.

The Windows profile supports a console process, Service Control Manager services, local read-only WebAdmin, Stage IV account administration, offline backup and recovery, and deployment of renewed ADCS certificates. Stage IV adds email-based login, account and ban management, and audit history. The Remote WebAdmin gateway with TOTP and WebAuthn remains a Linux feature. Production approval requires qualification on both Windows Server images. [Stage IV service setup](STAGE_IV_DEDICATED_SERVICE.md)

## Build from one checkout

Use Node.js 24 and PowerShell 7.4 or newer. From the repository root build the React/TypeScript panel and the local Node adapter.

```powershell
npm --prefix webadmin ci --no-audit --no-fund
npm --prefix webadmin run build
npm --prefix webadmin run build:windows
npm --prefix webadmin run build:windows-stage4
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

## Logs and GeoLite2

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

Run the installed GeoLite2 tool from elevated PowerShell. Install all three archives together. The managed hub reads the resulting versioned set from `%ProgramData%\dc24h\maxminddb` and detects new generations during operation.

```powershell
& "$env:ProgramFiles\dc24h\bin\dc24h-maxmind.exe" status
& "$env:ProgramFiles\dc24h\bin\dc24h-maxmind.exe" install C:\Geo\ASN.tar.gz C:\Geo\City.tar.gz C:\Geo\Country.tar.gz
```

For updates from a MaxMind account, use `configure ACCOUNT_ID LICENSE_FILE` with a protected license file. Run `check` from Windows Task Scheduler under an account that can maintain the data directory. Use `disable` to remove the saved update credentials.

## Install and update

Use a trusted ZIP from the intended commit. The SHA-256 inventory detects changes within the package. Verify the source separately before running scripts as administrator. Extract to a new directory. In elevated PowerShell run `./install.ps1` from that directory. The script installs the `dc24h` service under `NT SERVICE\dc24h`, starts it and checks the reported version through the private pipe.

- `%ProgramFiles%\dc24h` holds the EXE, dependent DLLs, WebAdmin, SQL catalog, translations and [profile](../../packaging/windows/profile.json).
- `%ProgramData%\dc24h` holds `dc24h.json`, `api.token` and the installed inventory. Keep private files on a local drive with one link, no reparse points, and access confined to SYSTEM, Administrators and the service. When adding a secret to this directory, inherit its ACL and use `icacls.exe <file> /setowner *S-1-5-32-544` in elevated PowerShell.
- Start the panel with `node "$env:ProgramFiles\dc24h\webadmin\windows-local.mjs"` from an authorized account. Open `http://127.0.0.1:5173/` to view telemetry and the user directory. If you change `api_token_file` in the hub configuration, set `DC24H_API_TOKEN_FILE` to the same token's absolute path before starting the panel. Other local users may reach the read-only HTTP adapter. Use a trusted host. The native bridge authenticates the pipe peer and verifies the response. The token stays outside the web root and the browser.

Back up data and private files before an update. Close the local panel, extract the new package and run its installer. Build 94 accepts an installed Build 92, 93 or 94 with matching migration levels. The installer verifies both inventories, waits for the service process to stop, swaps directories and checks the new hub through the configured token. After a successful check it restores the prior service state. A failed startup or status check restores the former directory and restarts a previously running service. Compatible updates leave SQL, secrets, ACLs and operator settings in place. Cross-platform upgrades and automatic schema changes are unsupported.

The installer serializes installation, upgrades and backup operations. After an unexpected termination, inspect the service, program directories and inventory before retrying. Rebuild the ZIP and inventory for every corrected Build 94 revision, including the EXE, DLLs and `windows-local.mjs` adapter. Migration levels remain 14 for the hub and 11 for WebAdmin.

## Backup and recovery rehearsal

The installed `maintenance/backup.ps1` copies the managed ProgramData files and optionally dumps the configured local MariaDB schema. It writes the resulting backup and its SHA-256 inventory to `%ProgramData%\dc24h-backups`, which is accessible to SYSTEM and Administrators. Keep a protected copy of the exact release ZIP and backup off the host. The backup contains private keys, credentials and account data.

From elevated PowerShell, stop `dc24h`, the installed `dc24h-stage4` and `dc24h-webadmin` services if present, and other database writers. Keep the hub's referenced configuration files inside `%ProgramData%\dc24h` and use relative paths within `dc24h.json`. For a database-enabled hub, supply the absolute path to the trusted MariaDB client directory. The operation needs permission to read the entire schema, including views, routines, triggers and events. Set `-SqlUser` and `-SqlPasswordFile` together when the hub account lacks those permissions. For a database-free hub, omit the MariaDB options.

A managed Stage IV installation adds the authority INI and SQL password, the gateway runtime JSON, and the shared account token to the protected backup. Restore stages those private files in `.stage4-state` under the recovered directory. Use the role-specific installation ACLs when restoring the Stage IV services. Reverse-proxy configuration and credentials outside the managed directories require their own backup.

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

## Configuration

Use `--config FILE` for the console. Copy the packaged `dc24h.ini.example` to a UTF-8 `dc24h.ini` for INI mode. Run `dc24h.exe --config dc24h.ini --check-config` before startup. The managed service starts with [dc24h.example.json](../../packaging/windows/dc24h.example.json). Relative paths resolve from the configuration directory. Run `Restart-Service dc24h` after changing service settings.

- To use INI protocol policy in the managed service, add `"protocol_file": "hub-policy.ini"` to the JSON. Move `address`, `adc_port`, `adcs_port`, `max_connections`, `hub_name` and `tls_timeout_seconds` to the corresponding INI sections. Repeat `listen` or `adcs_listen` for simultaneous IPv4 and IPv6. Keep the TLS paths, private API token and MariaDB credentials in JSON. Put the INI and its referenced files under `%ProgramData%\dc24h` to include them in the backup.
- INI settings cover user and share limits, MOTD, chat, search, transfer and role policies and Hublist registration. The hub reads separate profile and Hublist files at startup. Restart the hub to apply edits to those files.
- Use `dc24h-service-controller.exe status|start|stop|restart` to manage the installed service with the caller's SCM permissions. `dc24h-owner.exe` provisions the Owner and enrolls ADC credentials. Use a separate INI with `[database]` pointing to the local hub database and ADC authentication disabled. [Owner CLI](ADMIN_CORE.md)
- Set `address` to an IPv4 or IPv6 literal. Set `adc_port` to zero for TLS only. For ADCS set a distinct positive `adcs_port`, `certificate` to a PEM server chain, and `private_key` to its protected PEM key. Keep at least one listener. The default TLS handshake timeout is 10 seconds.
- Console mode can omit `api_token_file`. The installed profile needs the generated 64-hex-character token for its health check. Test it with `dc24h.exe --status PATH_TO_TOKEN`.
- For local MariaDB add a `database` object with `name`, `user`, `port`, and `password_file`. Use a TLS-capable server such as the tested MariaDB 11.4.14. For a new empty hub database, stop the hub and run `dc24h.exe --config FILE --migrate` with migration privileges. Normal startup requires clean hub schema 14. WebAdmin migration 11 remains the Stage IV compatibility marker. Windows status does not need the Stage IV database.
- For registered accounts add `account_key_file` to `database` and enable ADCS. Use the existing protected 64-character lowercase hex key matching the enrolled credentials. Account and ban snapshots refresh on a SQL worker. A failed account refresh suspends registered access until revalidation.
