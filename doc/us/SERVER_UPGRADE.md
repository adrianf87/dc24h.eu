# Offline upgrade — RC.1 Build 25

**Status: experimental implementation, production NO-GO until qualified.** See the [audit and acceptance gates](SERVER_UPGRADE_AUDIT.md). This is separate from fresh install and reset. The schema label is derived from CMake and WebAdmin (dc24h.eu RC.1 Build 25 for this build); numeric migration versions remain independent.

## Build 25 upgrade metadata and path

- Target hub and WebAdmin version: `0.9.20-rc.1+build.25`; release and schema label: `dc24h.eu RC.1 Build 25`. Browser manifest: `config/upgrades/0.9.20-rc.1+build.25.json`, accepting source Builds 20, 21, 22, 23, 24 and 25 subject to compatible installation inventory and migration history.
- SQL catalogs are unchanged: native migrations 1–12 and WebAdmin migrations 1–6. Do not add a dummy migration or modify applied migration checksums. Bootstrap records the new label and schema history in `dc24h_schema_versions`; inventory records the release, Git SHA and files in `dc24h_installed_releases` and `dc24h_installed_files`.
- Select the same database or a copy into an empty database in the browser wizard to preserve data. Retain accounts, roles, passwords, statuses, email, legacy mappings, ADC credentials and key, SMTP settings, history and bans. Legacy ADC1 credentials remain readable; new ADC2 credentials require no stored CID. Login never reads the persisted CID. Accounts without ADC credentials still require separate ADC password enrollment; a scrypt verifier cannot recover that password. Never automatically merge two existing Owners. Only the fresh-database option creates a new shared Owner without copying old data.
- Browser upgrade starts services after installation; offline mode below does not. Offline mode remains restricted to the legacy profile with separate Owners and three managed local SQL service accounts; it is not the path for browser deployments with a single external SQL account or one shared Owner.
- Qualify Build 24 → 25 on a copy before use: verify retention of the ADC key, correct-password login with different valid PID/CID pairs, wrong-password and PID/CID mismatch refusal, WebAdmin/email and inventory. Roll back using matched files, database and keys from the same pre-upgrade backup. Build 23 cannot read new ADC2 credentials; do not roll back binaries alone. Retain existing backups and certificates. A manifest is not production qualification.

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
