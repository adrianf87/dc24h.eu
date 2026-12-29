import { createHash } from "node:crypto";
import { readFileSync, readSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import mariadb, { type Connection } from "mariadb";
import { migrateStage4Database, provisionStage4Authority, provisionStage4Gateway, provisionStage4Hub } from "./stage4-database-setup.ts";
import { installerDatabase, stage4Identifier, stage4Migrations } from "./stage4-store.ts";

const nativeSchemaVersion = 14;
const maxInput = 8192;
const reservedUsers = ["root", "mysql", "mariadb", "admin"];

type Credentials = { user: string; password: string };
type ProvisioningInput = {
  database: string; port: number; admin: Credentials; authority: Credentials; gateway: Credentials; hub?: Credentials;
};

function badInput(): never { throw Error("Invalid Stage IV database provisioning input"); }

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) badInput();
  return value as Record<string, unknown>;
}

function credentials(value: unknown, service: boolean): Credentials {
  const { user, password, ...extras } = object(value);
  if (Object.keys(extras).length || typeof user !== "string" ||
      !(service ? stage4Identifier : /^[A-Za-z0-9_]{1,128}$/).test(user) ||
      (service && reservedUsers.includes(user)) || typeof password !== "string" ||
      !password || Buffer.byteLength(password) > 1024 || /[\u0000-\u001f\u007f\uD800-\uDFFF]/u.test(password) ||
      (service && (password.length < 20 || password !== password.trim() || new Set(password).size < 8))) badInput();
  return { user, password };
}

export function windowsStage4DatabaseInput(value: unknown): ProvisioningInput {
  const { database, port = 3306, admin: rawAdmin, authority: rawAuthority, gateway: rawGateway, hub: rawHub, ...extras } = object(value);
  if (Object.keys(extras).length || !installerDatabase(database) || typeof port !== "number" ||
      !Number.isInteger(port) || port < 1 || port > 65535) badInput();
  const admin = credentials(rawAdmin, false);
  const authority = credentials(rawAuthority, true);
  const gateway = credentials(rawGateway, true);
  const hub = rawHub === undefined ? undefined : credentials(rawHub, true);
  const identities = [admin, authority, gateway, ...(hub ? [hub] : [])];
  if (!gateway.user.endsWith("_production") || new Set(identities.map(({ user }) => user.toLowerCase())).size !== identities.length ||
      new Set(identities.map(({ password }) => password)).size !== identities.length) badInput();
  return { database, port, admin, authority, gateway, ...(hub ? { hub } : {}) };
}

type Migration = { version: number; name: string; checksum: string };

export function nativeMigrationHistory(root: string): Migration[] {
  const directory = join(root, "database/migrations");
  const manifest: unknown = JSON.parse(readFileSync(join(directory, "manifest.json"), "utf8"));
  const entries = object(manifest).migrations;
  if (!Array.isArray(entries) || entries.length !== nativeSchemaVersion) throw Error("Unexpected native migration catalog");
  return entries.map((entry: unknown, index) => {
    const { version, name, files } = object(entry);
    if (version !== index + 1 || typeof name !== "string" || !/^[a-z][a-z0-9_]{0,127}$/.test(name) ||
        !Array.isArray(files) || !files.length || files.length > 32 || new Set(files).size !== files.length)
      throw Error("Unexpected native migration catalog");
    const prefix = String(version).padStart(4, "0") + "_" + name;
    const filename = new RegExp("^" + prefix + "(?:_[0-9]{2})?\\.sql$");
    const checksum = createHash("sha256");
    for (const file of files) {
      if (typeof file !== "string" || !filename.test(file)) throw Error("Unexpected native migration filename");
      const source = readFileSync(join(directory, file));
      if (!source.length || source.length > 65_536 || source.includes(0) || source.includes(13))
        throw Error("Unexpected native migration SQL");
      if (files.length > 1) checksum.update(String(source.length) + ":");
      checksum.update(source);
    }
    return { version, name, checksum: checksum.digest("hex") };
  });
}

async function checkNativeSchema(db: Connection, history: Migration[]) {
  const [ledger] = await db.query("SELECT TABLE_TYPE AS kind, ENGINE AS engine FROM information_schema.TABLES " +
    "WHERE BINARY TABLE_SCHEMA=BINARY DATABASE() AND BINARY TABLE_NAME='dc24h_schema_migrations'") as
    { kind: string; engine: string }[];
  if (ledger?.kind !== "BASE TABLE" || ledger.engine !== "InnoDB")
    throw Error("Stage IV requires clean native database migrations");
  const rows = await db.query("SELECT version,name,checksum,state FROM dc24h_schema_migrations ORDER BY version LIMIT ?",
    [nativeSchemaVersion + 1]) as (Migration & { state: string })[];
  if (rows.length !== history.length || rows.some(({ version, name, checksum, state }, index) =>
    version !== history[index].version || name !== history[index].name || checksum !== history[index].checksum || state !== "applied"))
    throw Error("Stage IV requires clean native database migrations");
}

export async function provisionWindowsStage4Database(input: ProvisioningInput, root: string) {
  const endpoint = { host: "127.0.0.1", port: input.port };
  let phase = "native migration catalog";
  let db: Connection | undefined;
  const locks: string[] = [];
  try {
    const history = nativeMigrationHistory(root);
    phase = "MariaDB connection";
    db = await mariadb.createConnection({ ...endpoint, ...input.admin, database: input.database,
      connectTimeout: 3000, socketTimeout: 15000 });
    phase = "migration lock";
    const nativeLock = "dc24h:" + createHash("sha256").update(input.database).digest("hex").slice(0, 52);
    for (const lock of ["dc24h:stage4:init:" + input.database, nativeLock]) {
      const [row] = await db.query("SELECT GET_LOCK(?, 0) AS acquired", [lock]) as { acquired: number | bigint | null }[];
      if (Number(row?.acquired) !== 1) throw Error("Stage IV database migration is already running");
      locks.push(lock);
    }
    phase = "native schema verification";
    await checkNativeSchema(db, history);
    phase = "WebAdmin migrations";
    await migrateStage4Database(db, root);
    phase = "least-privilege SQL grants";
    await provisionStage4Gateway(db, input.database, input.gateway.user, input.gateway.password, endpoint);
    await provisionStage4Authority(db, input.database, input.authority.user, input.authority.password, endpoint, true);
    if (input.hub) { await provisionStage4Hub(db, input.database, input.hub.user, input.hub.password, endpoint); }
    return { database: input.database, native_schema: nativeSchemaVersion, webadmin_schema: stage4Migrations.length, sql_grants: "PASS" };
  } catch (error) {
    // Connector errors can include SQL or supplied credentials. Keep diagnostics fixed.
    if (error instanceof Error && ["Stage IV SQL user has a nonlocal account", "Unexpected grant option on Stage IV SQL account",
      "Unexpected existing Stage IV SQL grant", "Stage IV database migration is already running",
      "Stage IV requires clean native database migrations"].includes(error.message)) throw error;
    throw Error("Stage IV database provisioning failed during " + phase);
  } finally {
    if (db) {
      for (const lock of locks.reverse()) await db.query("DO RELEASE_LOCK(?)", [lock]).catch(() => {});
      await db.end().catch(() => {});
    }
  }
}

function readInput(): ProvisioningInput {
  const buffer = Buffer.alloc(maxInput + 1);
  try {
    let size = 0;
    for (;;) {
      const count = readSync(0, buffer, size, buffer.length - size, null);
      if (!count) break;
      size += count;
      if (size > maxInput) badInput();
    }
    const raw: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(0, size)));
    return windowsStage4DatabaseInput(raw);
  } catch {
    badInput();
  } finally {
    buffer.fill(0);
  }
}

if (import.meta.main) {
  try {
    if (process.argv.length !== 2) badInput();
    const root = fileURLToPath(new URL("../", import.meta.url));
    const result = await provisionWindowsStage4Database(readInput(), root);
    process.stdout.write(JSON.stringify(result) + "\n");
  } catch (error) {
    process.stderr.write((error instanceof Error ? error.message : "Stage IV database provisioning failed") + "\n");
    process.exitCode = 1;
  }
}
