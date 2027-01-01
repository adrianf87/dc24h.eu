# Offline upgrade — RC.2 Build 96

[Windows Server 2019, 2022 and 2025 x64 — installation and upgrade](WINDOWS.md)

**Status: experimental implementation, production NO-GO until qualified.** See the [audit and acceptance gates](SERVER_UPGRADE_AUDIT.md). The hub and WebAdmin each have a separate numeric migration version.

## Build 96 upgrade metadata and path

The Linux manifest supports direct upgrades from Build 94 and Build 95.
The Windows profile supports upgrades from Build 95 with matching migration
levels. Use the Build 96 inventory, hub, installer, account service, and
WebAdmin bundles. The target migration levels are 15 for the hub and 11 for
WebAdmin. [Linux manifest](../../config/upgrades/0.9.20-rc.2+build.96.json) · [Windows profile](../../packaging/windows/profile.json)

### Build 96 manual approval and rollback

Before the Owner approves the exact Build 96 revision for the private Remote
WebAdmin pilot, record the target platform, commit SHA, CI run IDs and attempts,
package digest, and the isolation and recovery results below.

- [ ] Check the required CI jobs for that SHA. On the candidate build, run
  `ctest --test-dir build --output-on-failure --no-tests=error -R '^(project[.]metadata|beta[.]release[.]gate|remote[.]gateway[.]config|remote[.]pilot[.]preflight|apache2[.]remote[.]gateway)$'`.
  Confirm each named test ran when its platform applies and check the WebAdmin
  test results. Confirm the native binaries, inventory and WebAdmin assets were
  built from the same commit, with migration levels 15 and 11. [CI guide](GITHUB_CI.md)
- [ ] Review the installation inventory. On Linux, verify `remote-main.mjs`,
  `remote-private-init.mjs`, `remote-mfa-tool.mjs` and
  `remote-passkey-recovery.mjs` under `/opt/dc24h/webadmin/dist` and both
  private configuration examples under `/opt/dc24h/config`. Update a separately
  installed portal from the same commit using the CMake `WebAdmin` component.
  On Windows, verify the tested ZIP, inventory and manual
  `dc24h-remote` service. Keep the listener on loopback and confirm that the
  private routes are absent from the public Stage IV vhost. [Gateway guide](REMOTE_GATEWAY.md)
- [ ] In isolation, verify the server certificate and the credential-free
  preflight with `dc24h-remote-pilot-check --ca-file FILE`. Check MFA login,
  logout, live permission revocation and the event-only audit records. Exercise
  private API interruption and recovery. Confirm metrics disappear during the
  fault and return only on a fresh authorized read. An SSH pilot requires a
  verified server host key and a workstation loopback bind. [Pilot procedure](REMOTE_PILOT.md)
- [ ] Rehearse rollback and record the Owner's explicit GO/NO-GO decision for
  this revision and environment. Keep the pilot stopped while any applicable
  check is pending or fails.

To roll back, stop the private gateway and close the SSH forward. Restore the
reviewed matching binaries, WebAdmin assets, configuration and service state.
If the hub upgrade changed SQL, use the matching database and grants from
the verified recovery set. Retain the newest TOTP replay history for every
retained secret, the current passkey revocations, rate-limit state and the
private audit chain. If only stale security state is available, keep the gateway
stopped for operator recovery. Verify certificate trust, MFA, permission checks
and audit continuity before the Owner approves a restart.
[Linux recovery](#upgrade-stages) · [Windows recovery](WINDOWS.md)

## Build 95 upgrade metadata and path

Build 95 supports a direct upgrade from Build 94. Use the Build 95 inventory
with the hub, installer, account service and WebAdmin bundles. The managed
installer applies hub migration 15 and updates the MariaDB grants for
moderation and the email queue. The WebAdmin migration level is 11.
[Build 95 manifest](../../config/upgrades/0.9.20-rc.2+build.95.json)

## Build 94 upgrade metadata and path

The [Build 94 manifest](../../config/upgrades/0.9.20-rc.2+build.94.json) supports
a direct upgrade from Build 93 with the current Stage IV installation inventory.
The migration levels are 14 for the hub and 11 for WebAdmin.

## Build 93 upgrade metadata and path

The [Build 93 manifest](../../config/upgrades/0.9.20-rc.2+build.93.json) supports
a direct upgrade from Build 92 on Debian and Ubuntu. Prepare the Stage IV inventory
from the Build 93 revision with the hub and installer executables, WebAdmin bundles,
PL/US translations and service configuration. The migration levels are 14 for the hub
and 11 for WebAdmin.

## Build 92 upgrade metadata and path

The [Build 92 manifest](../../config/upgrades/0.9.20-rc.2+build.92.json) allows
direct upgrades from Builds 87, 88, 89, 90 and 91. Apply the Stage IV inventory from
the target checkout, including the hub executables, WebAdmin bundles,
both language catalogs and generated service configuration. The target
uses hub migration 14 and WebAdmin migration 11. On Bullseye, prepare the
root-owned toolchain before building the target installer.
[Debian 11 profile](INSTALLATION.md#debian-11-amd64)

## Build 90 upgrade metadata and path

The [Build 90 manifest](../../config/upgrades/0.9.20-rc.2+build.90.json) allows direct upgrades from Builds 87, 88 and 89.

## Build 89 upgrade metadata and path

The [Build 89 manifest](../../config/upgrades/0.9.20-rc.2+build.89.json) allows direct upgrades from Builds 87 and 88.

## Build 88 upgrade metadata and path

The Stage IV installation inventory replaces the hub, account service, both WebAdmin builds and the English and Polish hub message catalogs. This revision uses native migration 14 and WebAdmin migration 11.

- The browser and offline installers use the [Build 88 manifest](../../config/upgrades/0.9.20-rc.2+build.88.json). It accepts RC.1 Builds 20–41 and RC.2 Builds 42–88 with compatible installation inventory and migration history. Build 87 can upgrade directly.
- The Stage IV inventory installs the live account and ban refresh in `/opt/dc24h/bin/dc24h`, the matching account service and `dc24h-owner`, and the rebuilt Stage IV panel and API bundle. For a standalone WebAdmin installation, rebuild and install the Vite assets with the CMake `WebAdmin` component from the same commit. The refresh uses the existing hub SQL read grants. [ADC authentication](ADC_AUTHENTICATION.md)
- The INF and TLS fixes are in the rebuilt `/opt/dc24h/bin/dc24h`. The updated public WebAdmin page and Stage IV API bundle are managed by the same inventory. Use the CMake `WebAdmin` component for a separate local installation.
- Update the hub, `dc24h-owner` and the Stage IV bootstrap bundle together from the same Build 88 commit. The installer uses the existing inventory for these files, including on an upgrade from an earlier Build 88 revision. Data-preserving upgrades retain enrolled passwords. A fresh enrollment takes a separate ADCS password.
- The Stage IV inventory includes the standalone controller at `/opt/dc24h/bin/dc24h-service-controller` and example unit, sysusers and Polkit files under `/opt/dc24h/config`. These examples are for manual configuration on hosts that use `dc24h.service`. Set the example unit's `ExecStart` to the installed binary path when provisioning that controller. Stage IV uses the unified `dc24h.eu.service` unit.
- Build 88 copies `remote-main.mjs` and the three private recovery tools from `webadmin/dist-server` to `/opt/dc24h/webadmin/dist`. The incident freshness fix is in `remote-main.mjs`. Build the hub and the Stage IV WebAdmin bundles from the same commit. The loopback Apache and systemd examples go in `/opt/dc24h/config` for manual setup. Stop the Remote WebAdmin gateway before upgrading. The installer checks the current inventory before replacing an existing bundle. [Remote WebAdmin](REMOTE_GATEWAY.md)
- The browser installer builds the hub and Stage IV WebAdmin bundles and checks the installation files before stopping the managed services. Offline preparation performs the same file checks before the SQL restore rehearsal. The checks include the hub systemd unit template and both `messages.tsv` catalogs. Both paths reuse the prepared bundles at installation.
- The terminal installer prepares and checks these files before writing the installation record. It checks that the Remote WebAdmin gateway is stopped before writing the record or resetting an interrupted installation.
- Both upgrade paths apply the managed listener, service and database settings to the existing `dc24h.ini`. Operator settings such as connection limits, log level and language are retained. The installer records the resulting configuration in the new inventory.
- Use `dc24h-install` built from the target Build 88 revision to get the updated offline rollback diagnostics. Run the same revision through the CMake `WebAdmin` component to update the private `remote.html` and its bundled assets. [Installer build](INSTALLATION.md#build-the-installer) · [WebAdmin assets](WEBADMIN.md)

## Build 87 installation notes

- The browser and offline installers use the Build 87 upgrade manifest for the hub and WebAdmin. It accepts RC.1 Builds 20–41 and RC.2 Builds 42–87 with compatible installation inventory and migration history. Build 86 can upgrade directly with hub migration level 14 and WebAdmin migration level 11. [Build 87 manifest](../../config/upgrades/0.9.20-rc.2+build.87.json)
- The Management fix needs a rebuilt `/opt/dc24h/bin/dc24h` and Vite bundle from the same Build 87 commit. The Stage IV inventory replaces the executable, including upgrades from an earlier Build 87 revision. Rebuild and install the Vite assets for local WebAdmin through the CMake `WebAdmin` component. [WebAdmin Management](WEBADMIN_MANAGEMENT.md#rc2-build-87) · [WebAdmin asset installation](WEBADMIN.md)
- For WebAdmin Users, install the new `/opt/dc24h/bin/dc24h` and the matching WebAdmin bundles through the Stage IV inventory. If you run a separate local WebAdmin, rebuild its Vite assets and local API adapter from the same commit. [WebAdmin Users](WEBADMIN_USERS.md#rc2-build-87)
- For the dashboard fixes, use the Stage IV inventory to replace the rebuilt hub, the maintenance WebAdmin bundle, and the Stage IV gateway and panel bundle from the same commit. [WebAdmin Dashboard](WEBADMIN_DASHBOARD.md#rc2-build-86)
- Install the hub and WebAdmin assets from the same Build 87 commit. After the maintenance process restarts, prove access again in Admin Core and use that account for maintenance operations. [Admin API](ADMIN_API.md#rc2-build-86)
- Update the hub, account service, WebAdmin assets and Stage IV initializer together. Native migration 14 preserves live kick history in `dc24h_live_kick_audit`. On installations with externally managed SQL grants, ensure both native services have `SELECT, INSERT, UPDATE (outcome)` on this table before starting Build 87. [Live moderation](LIVE_BANS.md)
- Install the rebuilt hub, both WebAdmin builds and `languages/us/messages.tsv` and `languages/pl/messages.tsv` from the same revision for the updated mute commands, localized responses and monitoring. [Mute](MUTE.md)
- The rebuilt `dc24h` executable at `/opt/dc24h/bin/dc24h` carries the Ban Core close-cause and `event=banned` logging fix, the live Kick close-cause and `event=kicked` logging fix, plus the earlier search filter, Feature Routing, ADC RES validation, Result Routing, Active/Passive and Search Security fixes. The Stage IV inventory covers replacement from an earlier Build 87 revision and records the new Git SHA. [Ban Core](BAN_CORE.md) · [Kick](KICK.md) · [Search Filters](SEARCH_FILTERS.md) · [Feature Routing](FEATURE_ROUTING.md) · [ADC RES](ADC_RES.md) · [Result Routing](RESULT_ROUTING.md) · [Active/Passive](ACTIVE_PASSIVE.md) · [Search Security](SEARCH_SECURITY.md)
- Build 87 source revisions are identified by their exact Git SHA in upgrade records. The C++20 Stage III driver, Beta evidence commands and recovery preflight are CMake test targets. Offline upgrades build the hub and WebAdmin with `BUILD_TESTING=OFF`.
- The native CTest suites and CI evidence tools build as test targets. The upgrade installer still builds and publishes the hub and WebAdmin from the same Build 87 checkout using the Stage IV installation inventory.
- Build 87 provides the optional `dc24h-public-stage2-preflight` and `dc24h-remote-pilot-check` targets with `BUILD_TESTING=OFF`. CMake installs them for standalone use. The Stage IV upgrade continues to use its managed service inventory.
- The native CI tests parse JUnit with Expat and check GitHub ZIP reports with libzip. Install `libexpat1-dev`, `libzip-dev` and `pkg-config` when building tests on Debian or Ubuntu. The offline upgrade build uses `BUILD_TESTING=OFF`.
- `ctest --test-dir build --output-on-failure -R '^beta\.(08\.|09\.)'` runs the Build 87 evidence and recovery suites. The WebAdmin rollback test needs Node.js and the dependencies from `npm ci` in `webadmin/`.
- `ctest --test-dir build --output-on-failure -R '^beta\.(04\.stage4\.|05\.stage(1|4)\.)'` runs the native Stage I and IV qualification suites. The matched recovery and rollback fixtures need MariaDB server and client tools. The SMTP fixture needs `msmtp` and `openssl`. Extended endurance and published rollback measurements run on GitHub-hosted Ubuntu.
- CTest runs the private Unix API, remote Apache gateway, and authenticated workload gate suites in C++. The disposable MariaDB suite runs persisted ban admission checks with a native executable.
- CTest runs `adcs.crypto`, `adcs.reload`, `chat.anti_flood.process`, `apache2.https` and `apache2.https.proxy` directly in C++. The installed WebAdmin browser test uses the same isolated Apache fixture.
- CTest runs the RCM, RES, SCH, STA/QUI, and ADCS transport process suites in C++. The tests use OpenSSL and `nlohmann-json3-dev`. Set `DC24H_REQUIRE_IPV6_LOOPBACK=1` to require IPv6 coverage in the RCM and ADCS suites.
- `ctest -R '^adc\.process$'` runs six ADC stream validation scenarios in C++. They cover fragmented and coalesced frames, recovery after malformed and oversized frames, independent client buffers and log privacy.
- `ctest -R '^adc\.msg\.process$'` runs the C++ MSG process test over ADC and ADCS. It covers fragmented frames, syntax recovery, rejected messages and log privacy. The test requires OpenSSL.
- CTest runs the CTM routing, recovery and privacy test directly in C++ over ADC and ADCS. Set `DC24H_REQUIRE_IPV6_LOOPBACK=1` to require IPv6 coverage. The CTM test needs OpenSSL and `nlohmann-json3-dev`.
- `ctest -R '^adc\.login\.process$'` runs the C++ guest-login suite over ADC and ADCS. It covers presence, rejected logins, deadlines and slow-reader handling. The ncdc scenarios require `libsqlite3-dev` on the test machine.
- The installer replaces the inventoried `dc24h.eu.service` or retires the inventoried separate units from older installations. The browser wizard starts `dc24h.eu.service` after provisioning and restores the previous service files and enablement on rollback.
- Systemd starts the C++ supervisor at `/opt/dc24h/bin/dc24h-service`. The installation inventory records this executable and the upgrade retires the previously inventoried supervisor script. The native installer reads the file plan directly and performs the scratch database rehearsal using the same upgrade engine. Managed certificates run through `/opt/dc24h/bin/dc24h-install-support`. When upgrading from an older installation, the installer inventories that binary and retires the verified legacy certificate script.
- The upgrade installs the native WebAdmin bridge, VPS preflight and TLS renewal programs. The inventory retires the verified legacy bridge and MaxMindDB scripts. Install `libarchive-dev` and `zlib1g-dev` before upgrading.
- Where managed TLS renewal is active, disable the timer and stop the TLS units during replacement. Before reactivation, install the new units and ADCS drop-in and update the existing Certbot hook path to use the new executable. Verify readiness in WebAdmin. [TLS renewal](TLS_AUTO_RENEWAL.md)
- If you use the static Apache HTTPS site, apply the Build 58 template to the site configuration with your existing hostname, asset directory and certificate paths. Validate the site before reloading Apache. [Apache2 HTTPS](APACHE2_HTTPS.md)
- Upgrades use the hub home saved in `/etc/dc24h/installer.json`. Earlier installations keep their original data paths. The file backup includes `hub/` and `webadmin/` for installations with a recorded home.
- Check the existing INI with the Build 87 hub and `--check-config` on the test copy. Supply the same `DC24H_CONNECTION_LOG` value used at startup. Rename files that have invalid UTF-8 paths, and update any references to them, before starting Build 87. [Configuration](CONFIGURATION.md)
- Build 58 can recover its own sockets after an unclean stop. If an earlier process left an orphaned socket, verify it is stale and remove it before starting the API. [API socket ownership and recovery](API.md#ownership-shutdown-and-failures)
- Verify the database password, API token and ADC key paths use trusted directories without symlinks. Check the database copy with `--database-status`. The `timeout` setting limits the whole migration run. [Database](DATABASE.md) · [History recovery](DATABASE_MIGRATIONS.md#recovering-migration-history)
- The hub reserves a `.1` path for each managed log. Check existing backups for mode `0600`, correct ownership and a single link, and move any unrelated files out of the reserved paths before the upgrade. The service sends stderr to journald. [Log retention](LOGGING.md#file-retention)
- Select the same database or a copy into an empty database in the browser wizard to preserve accounts, roles, passwords, email, legacy mappings, ADC credentials and key, SMTP settings, history and bans. Accounts without ADC credentials require ADC password enrollment. The fresh-database option creates one new shared Owner.
- Browser upgrade starts services after installation; offline mode below does not. Offline mode remains restricted to the legacy profile with separate Owners and three managed local SQL service accounts; it is not the path for browser deployments with a single external SQL account or one shared Owner.
- Exercise the upgrade on a copy. Verify `systemctl status dc24h.eu.service`, Owner ADCS login, the WebAdmin email code and the saved inventory. Review local drop-ins before upgrading. For rollback, restore the matching files, database, keys and previous service enablement from the pre-upgrade state.

## Supported profile

- Dedicated Debian/Ubuntu installation prepared in terminal or configuration-file mode, with a private installer.json, one current SQL release and file inventory. Supply the original config, endpoints, accounts and hub SQL password; both reset flags must be false. No host/account/config migration or remote DB. The three existing service SQL accounts must be localhost-only with grants limited to the application DB; the instance must be dedicated to dc24h.
- Local root socket authentication under /run. During maintenance disable TCP, binlog, event scheduler and replication; quiesce every SQL client, including local writers. Galera is unsupported. Do not start services or concurrent installers.
- Provision a separate empty disposable MariaDB instance with the same version, `character_set_server` and `collation_server` as the source. Use a different datadir, a socket under `/run`, no TCP, binlog or events, and only system schemas. Confirm the settings with `SELECT @@GLOBAL.character_set_server, @@GLOBAL.collation_server;`. MariaDB stores the connection collation in the procedure definitions checked by the rehearsal. Treat restored data as confidential and securely dispose of the scratch instance under the backup policy.
- Clean reviewed Git checkout, Node 24 LTS, all OS dependencies already installed, sufficient disk for multiple SQL copies and file archive. Keep a separate off-host backup.
- Disable and reload the Stage IV Apache site, stop the hub and WebAdmin/bridge/auth and any legacy units, and record the original service enablement. Drop-ins, untracked destinations and locally changed managed files block the upgrade. Do not restart services automatically.

## Commands (isolated test host first)

Build `dc24h-install` from the target checkout before running these commands. Use the socket of the operator-provisioned disposable instance. [Build the installer](INSTALLATION.md#build-the-installer)

```sh
sudo ./build-installer/dc24h-install --config /root/install-dc24h.conf --upgrade-plan
sudo ./build-installer/dc24h-install --config /root/install-dc24h.conf --upgrade-prepare \
  --upgrade-scratch-socket /run/dc24h-upgrade-test/mariadb.sock --allow-legacy-inventory
# Prepare a NEW empty scratch instance before applying.
sudo ./build-installer/dc24h-install --config /root/install-dc24h.conf --upgrade \
  --upgrade-scratch-socket /run/dc24h-upgrade-test/mariadb.sock \
  --allow-legacy-inventory --confirm-upgrade
```

Plan reads the installed version and verifies the files the upgrade will replace or retire. In the JSON, `file_checks.destination_issues` lists affected paths and reasons, and `file_checks.npm_issue` reports any npm inventory problem. Plan accepts the same `--allow-legacy-inventory` flag as prepare and apply. Those modes verify the files again. The config reader may tighten mode to 0600. Prepare builds the hub and all inventoried Stage IV WebAdmin bundles, backs up and rehearses restoration without changing production SQL or installed service files. Apply refuses a destructive reinstall of an already-installed SHA, repeats qualification and checks that the original has not changed. The legacy Build 5 inventory recorded only `node_modules/.package-lock.json`. Use `--allow-legacy-inventory` to replace the npm tree after backing up that older installation.

## Upgrade stages

1. Full SQL dump (tables, routines, triggers, events) plus matched file/private-state archive in root-only /var/backups/dc24h/<database>-upgrade-*/. The three service-account grants are privately captured in grants.json. Hashes and phases in upgrade.json; restore rehearsal and archive comparison.
2. Restore old SQL in scratch and compare logical data. Run new migrations on the clone, build a clean schema from the new catalogs, compare DDL, import all migrated data including history, Owners and credentials, and verify logical dumps, AUTO_INCREMENT and foreign keys. When v14 moves live kick history, the rehearsal compares every original audit row with its destination. Other row-count reductions or removed tables require an explicit reviewed transform.
3. Replace verified managed code and service files. Retire only old recorded non-secret code absent from the new allowlisted manifest. Preserve unknown files outside npm and protected state; modified managed files refuse. npm is a replaceable dependency tree, now inventoried including symlinks (link-target digest). OS packages and external certificates remain operator-managed.
4. Only after successful rehearsal drop/recreate production SQL using the qualified clean-schema dump and compare restored data before reconciling grants with bootstrap. Preserve installation ID, Owners, private keys, data and version history. A changed Git SHA records an upgrade even with the same label. No activation.
5. On handled failure after publication starts, attempt recovery of original SQL and file archive, quarantine failed installed files and restore the exact saved grants and verify the previous hub's database status. SIGKILL, host failure or failed recovery require manual matched restore. A journal status is not service-health proof. Never restart on partial state.

SIGINT and SIGTERM interrupt the source database queries, SQL dumps, and file archive
commands used for preparation. The installer lets an in-progress SQL write finish
before handling the interruption. The MariaDB CLI limits each metadata or
InnoDB lock wait to 30 seconds. The installer synchronizes the parent directory
of the recovery location before publishing backups. File rollback flushes the affected
filesystems after comparison with the archive. Verify the journal and recorded hashes before using
a bundle from an interrupted upgrade.

## Qualification limits

Not yet qualified on a real MariaDB/systemd pair. Requires A/B upgrades, injected failures at each phase, privilege/file verification and live ADC/ADCS/WebAdmin checks after controlled restart. No automatic config changes or custom DDL; complex grants and crash recovery need separate verification. Offline preparation is not production approval.
