import { execFileSync, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chownSync, closeSync, constants, fchownSync, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, readSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import mariadb from "mariadb";
import type { Connection } from "mariadb";
import { nativeInitFailure } from "./stage4-init-status.ts";
import {
  clearExistingDatabase, exportExistingUsers, importExportedUsers, inspectExistingDatabase,
} from "./stage4-db-migration.ts";
import type { ExportedUserData } from "./stage4-db-migration.ts";
import { recordInstallationInventory, validateInventoryPayload } from "./stage4-inventory.ts";
import { dbConnectionOptions, type DbEndpoint } from "./stage4-database-setup.ts";

export const install = "/opt/dc24h";
export const safeToken = () => randomBytes(32).toString("hex");
export const binary = (name: string) => join(install, "bin", name);
export const defaultConfig = "/etc/dc24h/stage4-webadmin-bootstrap.env";

export function command(path: string, args: string[], identity?: { uid: number; gid: number }) {
  const run = spawnSync(path, args, { timeout: 30_000, stdio: "ignore",
    env: { PATH: "/usr/bin:/bin", LANG: "C.UTF-8" }, ...(identity ? { uid: identity.uid, gid: identity.gid } : {}) });
  if (run.status !== 0) throw nativeInitFailure(path.split("/").pop() ?? "", run.status);
}

export function uidGid(user: string) {
  const run = (option: string) => Number(execFileSync("/usr/bin/id", [option, user],
    { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim());
  const ids = { uid: run("-u"), gid: run("-g") };
  if (!ids.uid || !ids.gid) throw Error("Missing dedicated service identity");
  return ids;
}

export function privateDirectory(path: string, uid: number, gid: number) {
  try {
    mkdirSync(path, { mode: 0o700 });
    chownSync(path, uid, gid);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  }
  const info = lstatSync(path);
  if (!info.isDirectory() || info.uid !== uid || info.gid !== gid ||
      (info.mode & 0o7777) !== 0o700) throw Error("Unsafe Stage IV state directory");
}

export function publish(path: string, content: string, uid = 0, gid = 0) {
  const parent = dirname(path);
  const fd = openSync(parent, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  const dir = "/proc/self/fd/" + fd;
  const target = dir + "/" + path.slice(parent.length + 1);
  const temporary = dir + "/.stage4-" + safeToken();
  try {
    const file = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
    try {
      writeFileSync(file, content);
      fchownSync(file, uid, gid);
      fsyncSync(file);
    } finally { closeSync(file); }
    renameSync(temporary, target);
    fsyncSync(fd);
  } finally {
    try { unlinkSync(temporary); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
    finally { closeSync(fd); }
  }
}

export function existingSecret(path: string, uid = 0) {
  let fd: number | undefined;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const info = fstatSync(fd);
    if (!info.isFile() || info.nlink !== 1 || info.uid !== uid ||
        (info.mode & 0o7777) !== 0o600 || info.size !== 64) throw Error("Unsafe runtime secret file");
    const result = readFileSync(fd, "ascii");
    if (!/^[0-9a-f]{64}$/.test(result)) throw Error("Malformed runtime secret file");
    return result;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    return null;
  } finally { if (fd !== undefined) closeSync(fd); }
}

export function nativeConfig(endpoint: DbEndpoint, name: string, user: string, passwordFile: string, api?: string) {
  const location = endpoint.socketPath
    ? "socket=" + endpoint.socketPath
    : "socket=\nhost=" + endpoint.host + "\nport=" + endpoint.port;
  return "[network]\nlisten=127.0.0.1:0\n[database]\nenabled=on\n" + location +
    "\nname=" + name + "\nuser=" + user + "\npassword_file=" + passwordFile +
    "\n[logging]\nconnections=off\nchat=off\nfile=stderr\n" +
    (api ? "[api]\nenabled=on\nsocket=/run/dc24h-stage4-auth/api.sock\ntoken_file=" + api + "\n" : "");
}

export async function verifyInstallation(db: Connection, id: string) {
  const tables = await db.query("SELECT TABLE_NAME name FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()") as
    { name: string }[];
  if (!tables.some(row => row.name === "dc24h_installation")) {
    const objects = await db.query("SELECT ROUTINE_NAME FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA=DATABASE() " +
      "UNION ALL SELECT EVENT_NAME FROM information_schema.EVENTS WHERE EVENT_SCHEMA=DATABASE() LIMIT 1") as unknown[];
    if (tables.length || objects.length) throw Error("Installer database belongs to another installation");
    await db.query("CREATE TABLE dc24h_installation (id CHAR(64) CHARACTER SET ascii PRIMARY KEY) ENGINE=InnoDB");
  }
  const owners = await db.query("SELECT id FROM dc24h_installation LIMIT 2") as { id: string }[];
  if (!owners.length && tables.length <= 1) {
    await db.query("INSERT INTO dc24h_installation (id) VALUES (?)", [id]);
  } else if (owners.length !== 1 || owners[0]!.id !== id) {
    throw Error("Installer database belongs to another installation");
  }
}

function readStdinText(maxBytes: number): string {
  const chunks: Buffer[] = [];
  let total = 0;
  const buf = Buffer.alloc(65536);
  for (;;) {
    const count = readSync(0, buf, 0, buf.length, null);
    if (!count) break;
    total += count;
    if (total > maxBytes) throw Error("Invalid inventory input length");
    chunks.push(Buffer.from(buf.subarray(0, count)));
  }
  buf.fill(0);
  if (!total) throw Error("Invalid inventory input length");
  const combined = Buffer.concat(chunks, total);
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(combined);
  } finally { combined.fill(0); }
}

export async function runRecordInventory() {
  if (process.geteuid?.() !== 0) throw Error("Bootstrap requires root");
  let raw: unknown;
  try { raw = JSON.parse(readStdinText(8 * 1024 * 1024)); }
  catch { throw Error("Invalid inventory payload"); }
  const payload = validateInventoryPayload(raw);
  const endpoint: DbEndpoint = {
    socketPath: payload.database.socket,
    host: payload.database.host ?? "127.0.0.1",
    port: payload.database.port ?? 3306,
  };
  const db = await mariadb.createConnection({
    ...dbConnectionOptions(endpoint),
    database: payload.database.name,
    user: payload.database.user,
    password: payload.database.password,
    connectTimeout: 3000,
    socketTimeout: 15000,
  });
  try {
    const summary = await recordInstallationInventory(db, payload);
    process.stdout.write(JSON.stringify(summary) + "\n");
  } finally {
    await db.end().catch(() => {});
  }
}

type DbOperationMode = "--inspect-db" | "--export-users" | "--clear-db" | "--import-users";

function parseDbOperationPayload(raw: unknown) {
  if (!raw || typeof raw !== "object") throw Error("Invalid database operation payload");
  const data = raw as Record<string, unknown>;
  const dbRaw = data.database as Record<string, unknown> | undefined;
  if (!dbRaw || typeof dbRaw !== "object" ||
      typeof dbRaw.name !== "string" || !/^[a-z][a-z0-9_]{0,26}$/.test(dbRaw.name) ||
      typeof dbRaw.user !== "string" || !/^[\x20-\x7e]{1,64}$/.test(dbRaw.user) ||
      typeof dbRaw.password !== "string" || Buffer.byteLength(dbRaw.password) > 1024) {
    throw Error("Invalid database operation settings");
  }
  const socket = typeof dbRaw.socket === "string" && dbRaw.socket.length ? dbRaw.socket : undefined;
  const host = typeof dbRaw.host === "string" && dbRaw.host.length ? dbRaw.host : "127.0.0.1";
  const port = dbRaw.port === undefined ? 3306 : Number(dbRaw.port);
  if (socket && !/^\/run\/(?:[a-z0-9_-]+\/)+[a-z0-9_.-]+\.sock$/.test(socket))
    throw Error("Invalid database operation socket");
  if (!/^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$/.test(host) || !Number.isInteger(port) || port < 1 || port > 65535)
    throw Error("Invalid database operation host or port");
  const installationId = typeof data.installation_id === "string" && /^[0-9a-f]{64}$/.test(data.installation_id)
    ? data.installation_id : undefined;
  return {
    endpoint: { socketPath: socket, host, port } as DbEndpoint,
    name: dbRaw.name,
    user: dbRaw.user,
    password: dbRaw.password,
    installationId,
    users: data.users as ExportedUserData | undefined,
  };
}

export async function runDatabaseOperation(mode: DbOperationMode) {
  if (process.geteuid?.() !== 0) throw Error("Bootstrap requires root");
  let raw: unknown;
  try { raw = JSON.parse(readStdinText(32 * 1024 * 1024)); }
  catch { throw Error("Invalid database operation payload"); }
  const payload = parseDbOperationPayload(raw);
  const db = await mariadb.createConnection({
    ...dbConnectionOptions(payload.endpoint),
    user: payload.user,
    password: payload.password,
    connectTimeout: 3000,
    socketTimeout: 30000,
  });
  try {
    if (mode === "--inspect-db") {
      process.stdout.write(JSON.stringify(
        await inspectExistingDatabase(db, payload.name, payload.installationId)) + "\n");
    } else if (mode === "--export-users") {
      process.stdout.write(JSON.stringify(await exportExistingUsers(db, payload.name)) + "\n");
    } else if (mode === "--clear-db") {
      process.stdout.write(JSON.stringify(await clearExistingDatabase(db, payload.name)) + "\n");
    } else {
      if (!payload.users || !Array.isArray(payload.users.accounts))
        throw Error("Invalid database operation payload");
      process.stdout.write(JSON.stringify(await importExportedUsers(db, payload.name, payload.users)) + "\n");
    }
  } finally {
    await db.end().catch(() => {});
  }
}
