import type { Connection } from "mariadb";
import { PRODUCT_NAME } from "../src/lib/branding.ts";
import { WEBADMIN_RELEASE_NAME, WEBADMIN_VERSION } from "../src/lib/status.ts";

export const CURRENT_RELEASE_NAME = `${PRODUCT_NAME} ${WEBADMIN_RELEASE_NAME}`;
export const CURRENT_HUB_VERSION = WEBADMIN_VERSION;
export const CURRENT_WEBADMIN_VERSION = WEBADMIN_VERSION;

export const INSTALLED_FILE_COMPONENTS = [
  "hub", "webadmin", "database", "systemd", "apache", "config", "script", "runtime",
] as const;
export type InstalledFileComponent = typeof INSTALLED_FILE_COMPONENTS[number];

export type InstalledFileEntry = {
  component: InstalledFileComponent;
  installed_path: string;
  source_path: string | null;
  sha256: string | null;
  file_size: number;
  file_mode: string;
  owner_user: string;
  owner_group: string;
  is_secret: boolean;
};

export type InventoryDatabaseConfig = {
  name: string;
  host?: string;
  port?: number;
  socket?: string;
  user: string;
  password: string;
};

export type InventoryPayload = {
  database: InventoryDatabaseConfig;
  installation_id: string;
  release_name: string;
  hub_version: string;
  webadmin_version: string;
  db_schema_version: string;
  git_commit?: string | null;
  files: InstalledFileEntry[];
};

const componentSet = new Set<string>(INSTALLED_FILE_COMPONENTS);
const safeText = (value: unknown, max: number): value is string =>
  typeof value === "string" && value.length >= 1 && value.length <= max && !/[\u0000-\u001f\u007f]/u.test(value);
const safeAscii = (value: unknown, max: number): value is string =>
  typeof value === "string" && value.length >= 1 && value.length <= max && /^[\x20-\x7e]+$/.test(value);

export function validateInventoryPayload(raw: unknown): InventoryPayload {
  if (!raw || typeof raw !== "object") throw Error("Invalid inventory payload");
  const data = raw as Record<string, unknown>;
  const dbRaw = data.database as Record<string, unknown> | undefined;
  if (!dbRaw || typeof dbRaw !== "object" ||
      typeof dbRaw.name !== "string" || !/^[a-z][a-z0-9_]{0,26}$/.test(dbRaw.name) ||
      !safeAscii(dbRaw.user, 64) || typeof dbRaw.password !== "string" ||
      Buffer.byteLength(dbRaw.password) > 1024) {
    throw Error("Invalid inventory database settings");
  }
  const socket = typeof dbRaw.socket === "string" && dbRaw.socket.length ? dbRaw.socket : undefined;
  const host = typeof dbRaw.host === "string" && dbRaw.host.length ? dbRaw.host : undefined;
  const port = dbRaw.port === undefined ? 3306 : Number(dbRaw.port);
  if (!socket && !host) throw Error("Inventory requires a database socket or host");
  if (socket && !/^\/run\/(?:[a-z0-9_-]+\/)+[a-z0-9_.-]+\.sock$/.test(socket))
    throw Error("Invalid inventory database socket");
  if (host && !/^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$/.test(host))
    throw Error("Invalid inventory database host");
  if (!Number.isInteger(port) || port < 1 || port > 65535)
    throw Error("Invalid inventory database port");

  if (typeof data.installation_id !== "string" || !/^[0-9a-f]{64}$/.test(data.installation_id))
    throw Error("Invalid installation_id");
  if (!safeText(data.release_name, 128) || !safeAscii(data.hub_version, 64) ||
      !safeAscii(data.webadmin_version, 64) || !safeText(data.db_schema_version, 128))
    throw Error("Invalid release metadata");
  const gitCommit = data.git_commit === undefined || data.git_commit === null || data.git_commit === ""
    ? null : data.git_commit;
  if (gitCommit !== null && (typeof gitCommit !== "string" || !/^[0-9a-f]{40}$/.test(gitCommit)))
    throw Error("Invalid git_commit");
  if (!Array.isArray(data.files) || data.files.length > 20000)
    throw Error("Invalid installed files list");

  const seenPaths = new Set<string>();
  const files: InstalledFileEntry[] = [];
  for (const item of data.files) {
    if (!item || typeof item !== "object") throw Error("Invalid installed file entry");
    const entry = item as Record<string, unknown>;
    if (typeof entry.component !== "string" || !componentSet.has(entry.component))
      throw Error("Invalid file component");
    if (!safeText(entry.installed_path, 512) || !entry.installed_path.startsWith("/") ||
        seenPaths.has(entry.installed_path))
      throw Error("Invalid or duplicate installed_path");
    seenPaths.add(entry.installed_path);
    const sourcePath = entry.source_path === undefined || entry.source_path === null || entry.source_path === ""
      ? null : entry.source_path;
    if (sourcePath !== null && !safeText(sourcePath, 512))
      throw Error("Invalid source_path");
    const isSecret = Boolean(entry.is_secret);
    const sha256 = isSecret ? null :
      (typeof entry.sha256 === "string" && /^[0-9a-f]{64}$/.test(entry.sha256) ? entry.sha256 : undefined);
    if (!isSecret && sha256 === undefined)
      throw Error("Invalid sha256 for non-secret file");
    const fileSize = Number(entry.file_size);
    if (!Number.isInteger(fileSize) || fileSize < 0)
      throw Error("Invalid file_size");
    if (typeof entry.file_mode !== "string" || !/^[0-7]{4}$/.test(entry.file_mode))
      throw Error("Invalid file_mode");
    if (!safeAscii(entry.owner_user, 64) || !safeAscii(entry.owner_group, 64))
      throw Error("Invalid file owner");
    files.push({
      component: entry.component as InstalledFileComponent,
      installed_path: entry.installed_path,
      source_path: sourcePath as string | null,
      sha256: sha256 ?? null,
      file_size: fileSize,
      file_mode: entry.file_mode,
      owner_user: entry.owner_user,
      owner_group: entry.owner_group,
      is_secret: isSecret,
    });
  }

  return {
    database: { name: dbRaw.name, host, port, socket, user: dbRaw.user, password: dbRaw.password },
    installation_id: data.installation_id,
    release_name: data.release_name,
    hub_version: data.hub_version,
    webadmin_version: data.webadmin_version,
    db_schema_version: data.db_schema_version,
    git_commit: gitCommit as string | null,
    files,
  };
}

async function migrationVersions(db: Connection) {
  const nativeRows = await db.query(
    "SELECT COALESCE(MAX(version), 0) v FROM dc24h_schema_migrations") as { v: number | bigint }[];
  const webRows = await db.query(
    "SELECT COALESCE(MAX(version), 0) v FROM dc24h_webadmin_schema_migrations") as { v: number | bigint }[];
  return {
    nativeVersion: Number(nativeRows[0]?.v ?? 0),
    webadminVersion: Number(webRows[0]?.v ?? 0),
  };
}

export async function syncSchemaVersion(
  db: Connection,
  info: {
    schema_version: string;
    hub_version: string;
    webadmin_version: string;
    at?: number;
  },
) {
  const { nativeVersion, webadminVersion } = await migrationVersions(db);
  const nowSeconds = info.at ?? Math.floor(Date.now() / 1000);
  const currentRows = await db.query(
    "SELECT id, schema_version, hub_version, webadmin_version, native_migration_version, webadmin_migration_version " +
    "FROM dc24h_schema_versions WHERE is_current=TRUE ORDER BY id DESC LIMIT 1") as {
      id: number | bigint;
      schema_version: string;
      hub_version: string;
      webadmin_version: string;
      native_migration_version: number;
      webadmin_migration_version: number;
    }[];
  const current = currentRows[0];
  if (current &&
      current.schema_version === info.schema_version &&
      current.hub_version === info.hub_version &&
      current.webadmin_version === info.webadmin_version &&
      Number(current.native_migration_version) === nativeVersion &&
      Number(current.webadmin_migration_version) === webadminVersion) {
    return {
      schema_version: info.schema_version,
      native_migration_version: nativeVersion,
      webadmin_migration_version: webadminVersion,
      updated: false,
    };
  }
  await db.query("UPDATE dc24h_schema_versions SET is_current=FALSE WHERE is_current=TRUE");
  await db.query(
    "INSERT INTO dc24h_schema_versions " +
    "(schema_version, hub_version, webadmin_version, native_migration_version, webadmin_migration_version, " +
    "previous_schema_version, applied_at, is_current) VALUES (?,?,?,?,?,?,?,TRUE)",
    [info.schema_version, info.hub_version, info.webadmin_version, nativeVersion, webadminVersion,
      current?.schema_version ?? null, nowSeconds],
  );
  return {
    schema_version: info.schema_version,
    native_migration_version: nativeVersion,
    webadmin_migration_version: webadminVersion,
    updated: true,
  };
}

export async function recordInstallationInventory(
  db: Connection,
  payload: Omit<InventoryPayload, "database">,
  nowSeconds = Math.floor(Date.now() / 1000),
) {
  await db.beginTransaction();
  try {
    const { nativeVersion, webadminVersion } = await migrationVersions(db);
    const currentRows = await db.query(
      "SELECT id, installation_id, release_name, hub_version, webadmin_version, db_schema_version, " +
      "native_migration_version, webadmin_migration_version, git_commit, action " +
      "FROM dc24h_installed_releases WHERE is_current=TRUE ORDER BY id DESC LIMIT 1 FOR UPDATE") as {
        id: number | bigint;
        installation_id: string;
        release_name: string;
        hub_version: string;
        webadmin_version: string;
        db_schema_version: string;
        native_migration_version: number;
        webadmin_migration_version: number;
        git_commit: string | null;
        action: "install" | "upgrade";
      }[];
    const current = currentRows[0];
    let releaseId: number;
    let action: "install" | "upgrade";
    if (current &&
        current.installation_id === payload.installation_id &&
        current.release_name === payload.release_name &&
        current.hub_version === payload.hub_version &&
        current.webadmin_version === payload.webadmin_version &&
        current.db_schema_version === payload.db_schema_version &&
        current.git_commit === (payload.git_commit ?? null) &&
        Number(current.native_migration_version) === nativeVersion &&
        Number(current.webadmin_migration_version) === webadminVersion) {
      releaseId = Number(current.id);
      action = current.action;
      await db.query(
        "UPDATE dc24h_installed_releases SET git_commit=?, installed_at=? WHERE id=?",
        [payload.git_commit ?? null, nowSeconds, releaseId],
      );
    } else {
      action = current ? "upgrade" : "install";
      await db.query("UPDATE dc24h_installed_releases SET is_current=FALSE WHERE is_current=TRUE");
      const inserted = await db.query(
        "INSERT INTO dc24h_installed_releases " +
        "(installation_id, release_name, hub_version, webadmin_version, db_schema_version, " +
        "native_migration_version, webadmin_migration_version, git_commit, action, installed_at, is_current) " +
        "VALUES (?,?,?,?,?,?,?,?,?,?,TRUE)",
        [payload.installation_id, payload.release_name, payload.hub_version, payload.webadmin_version,
          payload.db_schema_version, nativeVersion, webadminVersion, payload.git_commit ?? null, action, nowSeconds],
      ) as { insertId: number | bigint };
      releaseId = Number(inserted.insertId);
    }

    await syncSchemaVersion(db, {
      schema_version: payload.db_schema_version,
      hub_version: payload.hub_version,
      webadmin_version: payload.webadmin_version,
      at: nowSeconds,
    });

    await db.query("DELETE FROM dc24h_installed_files WHERE release_id=?", [releaseId]);
    for (const file of payload.files) {
      await db.query(
        "INSERT INTO dc24h_installed_files " +
        "(release_id, component, installed_path, source_path, sha256, file_size, file_mode, " +
        "owner_user, owner_group, is_secret, installed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        [releaseId, file.component, file.installed_path, file.source_path, file.sha256, file.file_size,
          file.file_mode, file.owner_user, file.owner_group, file.is_secret, nowSeconds],
      );
    }
    await db.commit();
    return {
      release_id: releaseId,
      action,
      release_name: payload.release_name,
      hub_version: payload.hub_version,
      webadmin_version: payload.webadmin_version,
      db_schema_version: payload.db_schema_version,
      native_migration_version: nativeVersion,
      webadmin_migration_version: webadminVersion,
      files_recorded: payload.files.length,
    };
  } catch (error) {
    await db.rollback().catch(() => {});
    throw error;
  }
}
