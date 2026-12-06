# Offline upgrade — RC.2 Build 44

**Status: experimental implementation, production NO-GO until qualified.** See the [audit and acceptance gates](SERVER_UPGRADE_AUDIT.md). This is separate from fresh install and reset. The schema label is derived from CMake and WebAdmin (dc24h.eu RC.2 Build 44 for this build); numeric migration versions remain independent.

## Build 44 upgrade metadata and path

- The browser upgrade manifest `config/upgrades/0.9.20-rc.2+build.44.json` accepts RC.1 Builds 20–41 and RC.2 Builds 42–44 with compatible installation inventory and migration history. The target hub and WebAdmin version is `0.9.20-rc.2+build.44`. WebAdmin migration 10 caps the saved idle timeout and existing session deadlines at 12 hours from their last activity.
- Build 44 uses native migration 12 and WebAdmin migration 10. The installer stops and retires the four inventoried units and installs `dc24h.eu.service`. The browser installer starts the new unit after provisioning and restores the former service files and enablement if it rolls back.
- Upgrades use the hub home saved in `/etc/dc24h/installer.json`. Earlier installations keep their original data paths. The file backup includes `hub/` and `webadmin/` for installations with a recorded home.
- Select the same database or a copy into an empty database in the browser wizard to preserve accounts, roles, passwords, email, legacy mappings, ADC credentials and key, SMTP settings, history and bans. Accounts without ADC credentials require ADC password enrollment. The fresh-database option creates one new shared Owner.
- Browser upgrade starts services after installation; offline mode below does not. Offline mode remains restricted to the legacy profile with separate Owners and three managed local SQL service accounts; it is not the path for browser deployments with a single external SQL account or one shared Owner.
- Exercise the upgrade on a copy. Verify `systemctl status dc24h.eu.service`, Owner ADCS login, the WebAdmin email code and the saved inventory. Review local drop-ins before upgrading. For rollback, restore the matching files, database, keys and previous service enablement from the pre-upgrade state.

## Supported profile

- Dedicated Debian/Ubuntu installation created by install_dc24h.py, with a private installer.json, one current SQL release and file inventory. Supply the original config, endpoints, accounts and hub SQL password; both reset flags must be false. No host/account/config migration or remote DB. The three existing service SQL accounts must be localhost-only with grants limited to the application DB; the instance must be dedicated to dc24h.
- Local root socket authentication under /run. During maintenance disable TCP, binlog, event scheduler and replication; quiesce every SQL client, including local writers. Galera is unsupported. Do not start services or concurrent installers.
- Provision a separate empty disposable MariaDB instance of the same version with a different datadir, a socket under /run, no TCP/binlog/events, and only system schemas. The installer does not create/start this server. Treat restored data as confidential and securely dispose of the scratch instance under the backup policy.
- Clean reviewed Git checkout, Node 24 LTS, all OS dependencies already installed, sufficient disk for multiple SQL copies and file archive. Keep a separate off-host backup.
- Disable and reload the Stage IV Apache site, stop the hub and WebAdmin/bridge/auth and any legacy units, and record the original service enablement. Drop-ins, untracked destinations and locally changed managed files block the upgrade. Do not restart services automatically.

## Commands (isolated test host first)

The example socket must be replaced with the operator-provisioned disposable instance.

```sh
sudo python3 scripts/install_dc24h.py --config /root/install-dc24h.conf --upgrade-plan
sudo python3 scripts/install_dc24h.py --config /root/install-dc24h.conf --upgrade-prepare \
  --upgrade-scratch-socket /run/dc24h-upgrade-test/mariadb.sock --allow-legacy-inventory
# Prepare a NEW empty scratch instance before applying.
sudo python3 scripts/install_dc24h.py --config /root/install-dc24h.conf --upgrade \
  --upgrade-scratch-socket /run/dc24h-upgrade-test/mariadb.sock \
  --allow-legacy-inventory --confirm-upgrade
```

Plan reads version/path metadata and does not clear or install (config reader may tighten mode to 0600). Prepare builds, backs up and rehearses restoration/reconstruction without changing production SQL or installed service files. Apply refuses a destructive reinstall of an already-installed SHA, repeats qualification and checks that the original has not changed. The legacy Build 5 inventory recorded only node_modules/.package-lock.json; explicit --allow-legacy-inventory permits replacing that dedicated npm tree after backup, not bypassing a newer complete inventory.

## Upgrade stages

1. Full SQL dump (tables, routines, triggers, events) plus matched file/private-state archive in root-only /var/backups/dc24h/<database>-upgrade-*/. The three service-account grants are privately captured in grants.json. Hashes and phases in upgrade.json; restore rehearsal and archive comparison.
2. Restore old SQL in scratch and compare logical data. Run new migrations on the clone, build a clean schema from the new catalogs, compare DDL, import all migrated data including history/Owners/credentials, verify logical dumps, AUTO_INCREMENT and foreign keys. Unexpected schema/objects fail closed; removing an existing table or reducing its row count requires an explicit reviewed transform.
3. Replace verified managed code and service files. Retire only old recorded non-secret code absent from the new allowlisted manifest. Preserve unknown files outside npm and protected state; modified managed files refuse. npm is a replaceable dependency tree, now inventoried including symlinks (link-target digest). OS packages and external certificates remain operator-managed.
4. Only after successful rehearsal drop/recreate production SQL using the qualified clean-schema dump and compare restored data before reconciling grants with bootstrap. Preserve installation ID, Owners, private keys, data and version history. A changed Git SHA records an upgrade even with the same label. No activation.
5. On handled failure after publication starts, attempt recovery of original SQL and file archive, quarantine failed installed files and restore the exact saved grants and verify the previous hub's database status. SIGKILL, host failure or failed recovery require manual matched restore. A journal status is not service-health proof. Never restart on partial state.

## Qualification limits

Not yet qualified on a real MariaDB/systemd pair. Requires A/B upgrades, injected failures at each phase, privilege/file verification and live ADC/ADCS/WebAdmin checks after controlled restart. No automatic config changes or custom DDL; complex grants and crash recovery need separate verification. Offline preparation is not production approval.
