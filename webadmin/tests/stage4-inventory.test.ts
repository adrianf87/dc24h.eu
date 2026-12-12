import assert from "node:assert/strict";
import { test } from "node:test";
import type { Connection } from "mariadb";
import {
  CURRENT_HUB_VERSION,
  CURRENT_RELEASE_NAME,
  CURRENT_WEBADMIN_VERSION,
  recordInstallationInventory,
  syncSchemaVersion,
  validateInventoryPayload,
} from "../server/stage4-inventory.ts";

function samplePayload() {
  return {
    database: {
      name: "dc24h",
      host: "127.0.0.1",
      port: 3306,
      socket: "/run/mysqld/mysqld.sock",
      user: "root",
      password: "",
    },
    installation_id: "a".repeat(64),
    release_name: CURRENT_RELEASE_NAME,
    hub_version: CURRENT_HUB_VERSION,
    webadmin_version: CURRENT_WEBADMIN_VERSION,
    db_schema_version: CURRENT_RELEASE_NAME,
    git_commit: "1".repeat(40),
    files: [
      {
        component: "hub",
        installed_path: "/opt/dc24h/bin/dc24h",
        source_path: "build/dc24h",
        sha256: "b".repeat(64),
        file_size: 123456,
        file_mode: "0755",
        owner_user: "root",
        owner_group: "root",
        is_secret: false,
      },
      {
        component: "config",
        installed_path: "/var/lib/dc24h-stage3/adc.key",
        source_path: "generated:hub-adc-key",
        sha256: "f".repeat(64),
        file_size: 64,
        file_mode: "0600",
        owner_user: "dc24h-stage3",
        owner_group: "dc24h-stage3",
        is_secret: true,
      },
    ],
  };
}

test("release metadata matches dc24h.eu RC.2 Build 58 and validates inventory payloads", () => {
  assert.equal(CURRENT_RELEASE_NAME, "dc24h.eu RC.2 Build 58");
  assert.equal(CURRENT_HUB_VERSION, "0.9.20-rc.2+build.58");
  assert.equal(CURRENT_WEBADMIN_VERSION, "0.9.20-rc.2+build.58");

  const parsed = validateInventoryPayload(samplePayload());
  assert.equal(parsed.files.length, 2);
  assert.equal(parsed.files[0]!.sha256, "b".repeat(64));
  // Secret files never store a hash in SQL.
  assert.equal(parsed.files[1]!.is_secret, true);
  assert.equal(parsed.files[1]!.sha256, null);

  // TCP-only host/port payload without Unix socket is accepted.
  const tcpOnly = samplePayload();
  tcpOnly.database.socket = "";
  tcpOnly.database.host = "db.internal.example";
  tcpOnly.database.port = 3307;
  const parsedTcp = validateInventoryPayload(tcpOnly);
  assert.equal(parsedTcp.database.socket, undefined);
  assert.equal(parsedTcp.database.host, "db.internal.example");
  assert.equal(parsedTcp.database.port, 3307);

  // Reject missing sha256 on non-secret file, duplicate paths, and invalid ports.
  const missingHash = samplePayload();
  missingHash.files[0]!.sha256 = "";
  assert.throws(() => validateInventoryPayload(missingHash), /Invalid sha256/);

  const dup = samplePayload();
  dup.files.push({ ...dup.files[0]! });
  assert.throws(() => validateInventoryPayload(dup), /duplicate installed_path/);

  const badPort = samplePayload();
  badPort.database.port = 70000;
  assert.throws(() => validateInventoryPayload(badPort), /Invalid inventory database port/);
});

test("recordInstallationInventory and syncSchemaVersion track initial install, retry and upgrades", async () => {
  type ReleaseRow = {
    id: number; installation_id: string; release_name: string; hub_version: string;
    webadmin_version: string; db_schema_version: string; native_migration_version: number;
    webadmin_migration_version: number; git_commit: string | null; action: "install" | "upgrade";
    installed_at: number; is_current: boolean;
  };
  type SchemaRow = {
    id: number; schema_version: string; hub_version: string; webadmin_version: string;
    native_migration_version: number; webadmin_migration_version: number;
    previous_schema_version: string | null; applied_at: number; is_current: boolean;
  };
  type FileRow = {
    release_id: number; component: string; installed_path: string; source_path: string | null;
    sha256: string | null; file_size: number; file_mode: string; owner_user: string;
    owner_group: string; is_secret: boolean; installed_at: number;
  };

  const nativeMax = 13;
  let webMax = 10;
  const releases: ReleaseRow[] = [];
  const schemas: SchemaRow[] = [];
  const files: FileRow[] = [];

  const mockDb = {
    async beginTransaction() {},
    async commit() {},
    async rollback() {},
    async query(sql: string, params: unknown[] = []) {
      if (sql.includes("FROM dc24h_schema_migrations")) return [{ v: nativeMax }];
      if (sql.includes("FROM dc24h_webadmin_schema_migrations")) return [{ v: webMax }];
      if (sql.startsWith("SELECT id, installation_id")) {
        return releases.filter(r => r.is_current).slice(-1);
      }
      if (sql.startsWith("UPDATE dc24h_installed_releases SET is_current=FALSE")) {
        for (const r of releases) r.is_current = false;
        return { affectedRows: releases.length };
      }
      if (sql.startsWith("UPDATE dc24h_installed_releases SET git_commit=?")) {
        const target = releases.find(r => r.id === params[2]);
        if (target) { target.git_commit = params[0] as string | null; target.installed_at = params[1] as number; }
        return { affectedRows: 1 };
      }
      if (sql.startsWith("INSERT INTO dc24h_installed_releases")) {
        const id = releases.length + 1;
        releases.push({
          id,
          installation_id: params[0] as string,
          release_name: params[1] as string,
          hub_version: params[2] as string,
          webadmin_version: params[3] as string,
          db_schema_version: params[4] as string,
          native_migration_version: params[5] as number,
          webadmin_migration_version: params[6] as number,
          git_commit: params[7] as string | null,
          action: params[8] as "install" | "upgrade",
          installed_at: params[9] as number,
          is_current: true,
        });
        return { insertId: id };
      }
      if (sql.startsWith("SELECT id, schema_version")) {
        return schemas.filter(s => s.is_current).slice(-1);
      }
      if (sql.startsWith("UPDATE dc24h_schema_versions SET is_current=FALSE")) {
        for (const s of schemas) s.is_current = false;
        return { affectedRows: schemas.length };
      }
      if (sql.startsWith("INSERT INTO dc24h_schema_versions")) {
        const id = schemas.length + 1;
        schemas.push({
          id,
          schema_version: params[0] as string,
          hub_version: params[1] as string,
          webadmin_version: params[2] as string,
          native_migration_version: params[3] as number,
          webadmin_migration_version: params[4] as number,
          previous_schema_version: params[5] as string | null,
          applied_at: params[6] as number,
          is_current: true,
        });
        return { insertId: id };
      }
      if (sql.startsWith("DELETE FROM dc24h_installed_files")) {
        const rid = params[0] as number;
        for (let i = files.length - 1; i >= 0; i--) {
          if (files[i]!.release_id === rid) files.splice(i, 1);
        }
        return { affectedRows: 1 };
      }
      if (sql.startsWith("INSERT INTO dc24h_installed_files")) {
        files.push({
          release_id: params[0] as number,
          component: params[1] as string,
          installed_path: params[2] as string,
          source_path: params[3] as string | null,
          sha256: params[4] as string | null,
          file_size: params[5] as number,
          file_mode: params[6] as string,
          owner_user: params[7] as string,
          owner_group: params[8] as string,
          is_secret: params[9] as boolean,
          installed_at: params[10] as number,
        });
        return { affectedRows: 1 };
      }
      throw Error("Unexpected SQL in mock: " + sql);
    },
  } as unknown as Connection;

  const previousRelease = "dc24h.eu RC.2 Build 45";
  const previousVersion = "0.9.20-rc.2+build.45";
  const initial = validateInventoryPayload({ ...samplePayload(), release_name: previousRelease,
    hub_version: previousVersion, webadmin_version: previousVersion, db_schema_version: previousRelease });
  const first = await recordInstallationInventory(mockDb, initial, 1700000000);
  assert.equal(first.action, "install");
  assert.equal(first.release_id, 1);
  assert.equal(first.db_schema_version, previousRelease);
  assert.equal(first.files_recorded, 2);
  assert.equal(releases.length, 1);
  assert.equal(schemas.length, 1);
  assert.equal(schemas[0]!.previous_schema_version, null);
  assert.equal(files.length, 2);

  // Idempotent retry on the same version keeps a single release and schema row.
  const retry = await recordInstallationInventory(mockDb, initial, 1700000100);
  assert.equal(retry.release_id, 1);
  assert.equal(retry.action, "install");
  assert.equal(releases.length, 1);
  assert.equal(schemas.length, 1);

  // Syncing the same schema version directly is a no-op.
  const noop = await syncSchemaVersion(mockDb, {
    schema_version: previousRelease,
    hub_version: previousVersion,
    webadmin_version: previousVersion,
    at: 1700000200,
  });
  assert.equal(noop.updated, false);

  // A different source SHA with the same version is still an upgrade.
  const sameLabel = await recordInstallationInventory(mockDb,
    { ...initial, git_commit: "3".repeat(40) }, 1700000300);
  assert.equal(sameLabel.action, "upgrade");
  assert.equal(sameLabel.release_id, 2);
  assert.equal(releases[0]!.is_current, false);
  assert.equal(files.filter(f => f.release_id === 1).length, 2);
  assert.equal(schemas.length, 1);

  // Advancing the migration catalog marks previous rows non-current and chains previous_schema_version.
  webMax = 11;
  const upgradedPayload = validateInventoryPayload({
    ...samplePayload(),
    git_commit: "2".repeat(40),
  });
  const upgraded = await recordInstallationInventory(mockDb, upgradedPayload, 1700000500);
  assert.equal(upgraded.action, "upgrade");
  assert.equal(upgraded.release_id, 3);
  assert.equal(releases.length, 3);
  assert.equal(releases[0]!.is_current, false);
  assert.equal(releases[1]!.is_current, false);
  assert.equal(releases[2]!.is_current, true);
  assert.equal(schemas.length, 2);
  assert.equal(schemas[0]!.is_current, false);
  assert.equal(schemas[1]!.is_current, true);
  assert.equal(schemas[1]!.schema_version, CURRENT_RELEASE_NAME);
  assert.equal(schemas[1]!.previous_schema_version, previousRelease);
  assert.equal(schemas[1]!.native_migration_version, 13);
  assert.equal(schemas[1]!.webadmin_migration_version, 11);
});
