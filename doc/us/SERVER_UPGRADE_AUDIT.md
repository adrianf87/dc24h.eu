# Server and database upgrade audit — RC.1 Build 5

Historical pre-implementation audit. See the experimental [offline upgrade mode](SERVER_UPGRADE.md); production NO-GO remains until qualified.

**Status: upgrade design / NO-GO for automated production upgrades.**
Static review of [e988d92](https://github.com/adrianf87/dc24h.eu/commit/e988d9281a4e1faadef63dc75224c277594f56d6), 2026-12-01. No live MariaDB/systemd installation or tests, no CI verification. This document does not enable an upgrade mode.

## Current implementation

| Area | Finding |
| --- | --- |
| Version | release_metadata() in [the installer](../../src/operations/installer/release.cpp) derives **dc24h.eu RC.1 Build 5** from DC24H_RELEASE_NAME. Hub and WebAdmin are 0.9.20-rc.1+build.5. |
| Schema | [0006_installation_inventory.sql](../../database/stage4/0006_installation_inventory.sql) defines dc24h_schema_versions; syncSchemaVersion() in [stage4-inventory.ts](../../webadmin/server/stage4-inventory.ts) records the release label, component versions, both numeric migration versions and prior label. Release labels are distinct from migration numbers (11 hub and 6 Stage IV migrations in the source catalogs). |
| Backup | backup_existing_database() uses mariadb-dump with single-transaction, routines, events and triggers; a private SQL file under /var/backups/dc24h/ has a SHA-256 digest. No restore rehearsal or matched private-state/file backup in this path. |
| Reset | prepare_existing_database() skips an empty database or one with the same installation ID. For a foreign nonempty database it requires confirmation or MARIADB_RESET_EXISTING=true, dumps it, optionally exports non-owner users directly from the old database, then removes database objects. This is reinstall, not full upgrade. |
| Import | [stage4-db-migration.ts](../../webadmin/server/stage4-db-migration.ts) imports selected accounts, verifiers, emails, nick/CID identities and bans, not the SQL dump. Owner accounts, ADC credentials, audit and installation/schema history are not restored by this route. An account is skipped only when the exact name bytes already exist. Other conflicts can be skipped, and account IDs/ban actors remapped. |
| Inventory | dc24h_installed_releases and dc24h_installed_files hold release, source SHA, source/destination paths, component, size, mode, owner/group, non-secret digest and secret flag. The catalog is incomplete. |
| Files | `stage4_install.py` overwrites selected artifacts; npm ci manages its own tree. The manifest includes only the node_modules lockfile, not every dependency file. Optional credentials output is written after inventory recording; AppArmor changes and system-package files are not comprehensively tracked. No old/new manifest retirement process exists. |

## Risks

- --reset-install removes private configuration, hub/WebAdmin state and the installation record. installation_record() and new file installation precede the database dump. This ordering is not safe for a general upgrade.
- Clearing SQL removes the migration, version and installation history tables; selected user import does not preserve them. The next inventory entry can be classified as install instead of upgrade.
- record_inventory() skips missing/duplicate paths. recordInstallationInventory() can reuse the current release ID and replace its file list even when the Git SHA changes but release labels and migration numbers do not. This is not immutable per-build history.
- SQL DDL is not a single reversible transaction. A successful dump is not proof of restoration. Do not remove production data or files before proving recovery.
- Inventory SQL paths are not an authorization to delete root-owned files. Preserve secrets, operator data, certificates, private state and OS package files.

## Target upgrade contract (not implemented)

Explicit upgrade mode separate from reinstall/reset; default to a non-mutating plan. Preserve installation ID, both Owners, credentials and compatible ADC/WebAdmin keys. Derive future version labels from source metadata, not hardcoded Build 5. Follow [rollback guidance](REBRAND_MIGRATION.md).

1. Read the prior release, source SHA, migration ledgers and manifest, verify completeness/compatibility and take an exclusive upgrade lock.
2. Stage the new build and manifest without replacing active artifacts; check space.
3. With operator approval quiesce all writers including external SQL clients; capture matched full SQL, private state, keys, configs, installed files and service state. Secure, hash and durably publish backups.
4. Restore the dump into an isolated MariaDB database or instance, then create a clean target schema from the new source migrations and explicitly transform the backed-up data into it. Preserve IDs, relationships, Owners, ADC credentials, audit, version and inventory history. Do not load old DDL into the new schema or silently discard unknown data. Validate counts, referential integrity, permissions and security state.
5. Generate a complete installer-owned manifest with bounded destination roots, file type, component, version, metadata, non-secret hashes and ownership policy (replaceable code, protected state, OS-managed). Include runtime/npm or treat them as wholly replaceable trees with separately complete manifests.
6. Compare manifests for added, changed, unchanged and retired files. Retire only previously managed code absent from the new manifest, after backup and validation of type, owner, hash and symlink-free containment. Preserve/report unknown or locally modified files, secrets and shared directories.
7. Only after target database and files qualify, switch in a controlled maintenance window. If the original database name is required, clear it only after successful restoration rehearsal with a matched rollback copy. Validate migrations, logins, privileges and file integrity; atomically record the new release as upgrade/current, retaining historical entries. Activation requires separate approval.
8. On any failure stop rather than continue with partial data. Restore matching old SQL, code, configuration and private state; verify before restarting services.

## Read-only SQL verification

Use the selected application database with an authorized account. Expect a single current row and Build 5 labels if that build completed successfully.

```sql
SELECT schema_version, hub_version, webadmin_version,
       native_migration_version, webadmin_migration_version,
       previous_schema_version
FROM dc24h_schema_versions WHERE is_current = TRUE;

SELECT id, release_name, db_schema_version, git_commit, action
FROM dc24h_installed_releases WHERE is_current = TRUE;

SELECT f.component, f.installed_path, f.file_size, f.file_mode, f.is_secret
FROM dc24h_installed_files f
JOIN dc24h_installed_releases r ON r.id = f.release_id
WHERE r.is_current = TRUE ORDER BY f.installed_path;
```

## Acceptance gates for implementation

- Fresh Build 5 and next-build upgrade with retained history, including a same-label/different-SHA update.
- Isolated real MariaDB restoration into a clean target schema, preserving every supported data class (Owners, credentials, ADC, bans, audit, inventory), counts and references; unexpected loss/conflict fails.
- Fault injection at dump, restore, disk-full, hash mismatch, incomplete manifest, DDL, file publication and switch boundaries; no destructive step before qualification and matched recovery after failure.
- A/B file inventory upgrade: verify replacements and retirement only of approved stale code; reject symlink and out-of-root paths, preserve secrets and local modifications.
- Real rollback of matched SQL/private state/code and ADC/ADCS/WebAdmin verification. Existing [installer tests](../../tests/install_dc24h_config_tests.cpp) and [inventory tests](../../webadmin/tests/stage4-inventory.test.ts) are a starting point, not proof of full upgrade.

Implementation and isolated qualification remain outstanding. This audit performs no reset, migration, upgrade or deployment.
