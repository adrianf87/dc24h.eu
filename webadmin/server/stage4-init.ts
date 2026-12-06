import { execFileSync, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  chownSync, chmodSync, closeSync, constants, fchownSync, fstatSync, fsyncSync, lstatSync, mkdirSync,
  mkdtempSync, openSync, readFileSync, readSync, realpathSync, renameSync, rmSync, unlinkSync, writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import mariadb from "mariadb";
import type { Connection } from "mariadb";
import { loadBootstrap, msmtpConfig } from "./stage4-bootstrap-config.ts";
import {
  clearExistingDatabase, exportExistingUsers, importExportedUsers, inspectExistingDatabase,
} from "./stage4-db-migration.ts";
import type { ExportedUserData } from "./stage4-db-migration.ts";
import {
  CURRENT_HUB_VERSION, CURRENT_RELEASE_NAME, CURRENT_WEBADMIN_VERSION,
  recordInstallationInventory, syncSchemaVersion, validateInventoryPayload,
} from "./stage4-inventory.ts";
import { withPinnedPrivateParent } from "./remote-private-path.ts";
import { stage4Migrations } from "./stage4-store.ts";

const install = "/opt/dc24h";
const readOnlyTables = ["dc24h_schema_migrations"];
const webTables = ["dc24h_challenges", "dc24h_registrations", "dc24h_attempts", "dc24h_sessions"];
const renamedTables = [...webTables, "dc24h_emails", "dc24h_audit", "dc24h_recovery"];
const inventoryTables = ["dc24h_installed_releases", "dc24h_schema_versions", "dc24h_installed_files"];
const sessionSettingsTable = "dc24h_webadmin_settings";
const passwordResetsTable = "dc24h_password_resets";
const schemaTables = [...renamedTables, ...inventoryTables, sessionSettingsTable, passwordResetsTable];
// The native hub already owns dc24h_schema_migrations: keep the WebAdmin catalog separate.
const legacyLedger = "stage4_schema_migrations";
const webLedger = "dc24h_webadmin_schema_migrations";
const legacyTable = (name: string) => name === webLedger ? legacyLedger :
  renamedTables.includes(name) ? name.replace(/^dc24h_/, "stage4_") : null;
const routines = ["stage4_confirm_registration", "stage4_confirm_owner"];
const columns = {
  dc24h_emails: "account_id,email,initial_owner,verified_at",
  dc24h_challenges: "ticket,kind,account_id,revision,code_mac,created_at,expires_at,attempts,delivered",
  dc24h_registrations: "ticket,username,email,verifier,terms_version",
  dc24h_attempts: "bucket,expires_at,hits",
  dc24h_sessions: "token,account_id,revision,issued_at,seen_at,expires_at",
  dc24h_webadmin_settings: "id,session_idle_seconds",
  dc24h_password_resets: "token,account_id,revision,mailbox_digest,verified_at,created_at,expires_at,delivered",
  dc24h_audit: "id,at_time,account_id,event,terms_version,terms_accepted_at",
  dc24h_recovery: "id,account_id,opened_at,closed_at,result",
  dc24h_installed_releases: "id,installation_id,release_name,hub_version,webadmin_version,db_schema_version,native_migration_version,webadmin_migration_version,git_commit,action,installed_at,is_current",
  dc24h_schema_versions: "id,schema_version,hub_version,webadmin_version,native_migration_version,webadmin_migration_version,previous_schema_version,applied_at,is_current",
  dc24h_installed_files: "id,release_id,component,installed_path,source_path,sha256,file_size,file_mode,owner_user,owner_group,is_secret,installed_at",
  dc24h_webadmin_schema_migrations: "version,checksum,applied_at",
};
const safeToken = () => randomBytes(32).toString("hex");
const binary = (name: string) => join(install, "bin", name);
const defaultConfig = "/etc/dc24h/stage4-webadmin-bootstrap.env";

function command(path: string, args: string[], identity?: { uid: number; gid: number }) {
  const run = spawnSync(path, args, { timeout: 30_000, stdio: "ignore",
    env: { PATH: "/usr/bin:/bin", LANG: "C.UTF-8" }, ...(identity ? { uid: identity.uid, gid: identity.gid } : {}) });
  if (run.status !== 0) throw Error("Native initialization command failed: " + path.split("/").pop());
}

function uidGid(user: string) {
  const run = (option: string) => Number(execFileSync("/usr/bin/id", [option, user],
    { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim());
  const ids = { uid: run("-u"), gid: run("-g") };
  if (!ids.uid || !ids.gid) throw Error("Missing dedicated service identity");
  return ids;
}

function privateDirectory(path: string, uid: number, gid: number) {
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

function publish(path: string, content: string, uid = 0, gid = 0) {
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

function existingSecret(path: string, uid = 0) {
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

type DbEndpoint = { socketPath?: string; host: string; port: number };
const dbConnectionOptions = (endpoint: DbEndpoint) =>
  endpoint.socketPath ? { socketPath: endpoint.socketPath } : { host: endpoint.host, port: endpoint.port };
const sqlAccountHost = (endpoint: DbEndpoint) =>
  endpoint.socketPath ? "localhost" : (endpoint.host === "127.0.0.1" || endpoint.host === "localhost" ? "127.0.0.1" : "%");

function nativeConfig(endpoint: DbEndpoint, name: string, user: string, passwordFile: string, api?: string) {
  const location = endpoint.socketPath
    ? "socket=" + endpoint.socketPath
    : "socket=\nhost=" + endpoint.host + "\nport=" + endpoint.port;
  return "[network]\nlisten=127.0.0.1:0\n[database]\nenabled=on\n" + location +
    "\nname=" + name + "\nuser=" + user + "\npassword_file=" + passwordFile +
    "\n[logging]\nconnections=off\nchat=off\nfile=stderr\n" +
    (api ? "[api]\nenabled=on\nsocket=/run/dc24h-stage4-auth/api.sock\ntoken_file=" + api + "\n" : "");
}

type Grant = { target: string; privileges: string };
const table = (name: string, privileges: string): Grant => ({ target: name, privileges });
const routine = (name: string): Grant => ({ target: "PROCEDURE " + name, privileges: "EXECUTE" });
const accountSQL = (user: string, host = "localhost") => "'" + user + "'@'" + host + "'";
const escaped = (name: string) => "`" + name + "`";

async function account(db: Connection, database: string, user: string, password: string, grants: Grant[],
  endpoint: DbEndpoint, allowExistingDbGrants = false, updatePasswordIfExists = false) {
  const allowed = new Map(grants.map(({ target, privileges }) => {
    const isRoutine = target.startsWith("PROCEDURE ");
    const qualified = escaped(database) + "." + escaped(target.replace(/^PROCEDURE /, ""));
    return [(isRoutine ? "PROCEDURE " : "") + qualified, privileges.split(", ")];
  }));
  const legacy = new Map(grants.flatMap(({ target, privileges }) => {
    const old = legacyTable(target);
    return old ? [[escaped(database) + "." + escaped(old), privileges.split(", ") ] as const] : [];
  }));
  const expectedHost = sqlAccountHost(endpoint);
  const users = await db.query("SELECT Host FROM mysql.user WHERE User=?", [user]) as { Host: string }[];
  const matchingHost = users.find(row => row.Host === expectedHost) ??
    (allowExistingDbGrants ? users.find(row => ["localhost", "127.0.0.1", "%"].includes(row.Host)) : undefined);
  if (!allowExistingDbGrants && users.some(row => row.Host !== expectedHost))
    throw Error("Stage IV SQL user has a nonlocal account");
  const targetHost = matchingHost?.Host ?? expectedHost;
  const name = accountSQL(user, targetHost);
  if (!matchingHost) {
    await db.query("CREATE USER " + name + " IDENTIFIED BY ?", [password]);
  } else if (updatePasswordIfExists) {
    await db.query("ALTER USER " + name + " IDENTIFIED BY ?", [password]);
  }
  const obsoleteGrants: { rights: string; target: string }[] = [];
  const dbWildcard = escaped(database) + ".*";
  for (const row of await db.query("SHOW GRANTS FOR " + name) as Record<string, string>[]) {
    const grant = Object.values(row)[0] ?? "";
    if (/\bWITH GRANT OPTION\b|\bWITH ADMIN OPTION\b/i.test(grant))
      throw Error("Unexpected grant option on Stage IV SQL account");
    if (grant.startsWith("GRANT USAGE ON *.* TO ")) continue;
    const match = /^GRANT (.+) ON (.+) TO /.exec(grant);
    if (allowExistingDbGrants && match && match[2] === dbWildcard) continue;
    const expected = match && allowed.get(match[2]!);
    const legacyRights = match && legacy.get(match[2]!);
    const rights = match?.[1]!.split(", ") ?? [];
    if (!match || !(expected ?? legacyRights) ||
        !rights.every(right => (expected ?? legacyRights)!.includes(right)))
      throw Error("Unexpected existing Stage IV SQL grant");
    // MariaDB retains table-level grants under their old names after RENAME TABLE.
    // Only remove the exact previously authorized grants for this service account.
    if (!expected && legacyRights)
      obsoleteGrants.push({ rights: match[1]!, target: match[2]! });
  }
  const check = await mariadb.createConnection({ ...dbConnectionOptions(endpoint), user, password, connectTimeout: 2000 });
  try { await check.ping(); } finally { await check.end(); }
  for (const { rights, target } of obsoleteGrants)
    await db.query("REVOKE " + rights + " ON " + target + " FROM " + name);
  for (const [target, rights] of allowed)
    await db.query("GRANT " + rights.join(", ") + " ON " + target + " TO " + name);
}

async function verifyInstallation(db: Connection, id: string) {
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

async function migrate(db: Connection, migrationRoot = install) {
  const ledgers = await db.query("SELECT TABLE_NAME name FROM information_schema.TABLES " +
    "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN (?,?)", [legacyLedger, webLedger]) as { name: string }[];
  if (ledgers.length > 1) throw Error("Conflicting Stage IV migration catalogs");
  let ledger = ledgers[0]?.name ?? legacyLedger;
  if (!ledgers.length) await db.query("CREATE TABLE " + legacyLedger + " (" +
    "version INT NOT NULL PRIMARY KEY, checksum CHAR(64) CHARACTER SET ascii NOT NULL," +
    "applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP) ENGINE=InnoDB");
  const applied = await db.query("SELECT version, checksum FROM " + ledger + " ORDER BY version") as
    { version: number; checksum: string }[];
  if (applied.some((row, index) => row.version !== index + 1) || applied.length > stage4Migrations.length)
    throw Error("Unexpected Stage IV migration catalog");
  // If a crash occurred after the atomic rename but before recording migration 4,
  // replay only the idempotent stored-procedure updates after checking all 8 tables.
  if ((ledger === webLedger && applied.length < 3) ||
      (ledger === legacyLedger && applied.length > 3))
    throw Error("Unexpected Stage IV migration catalog");
  for (const [index, file] of stage4Migrations.entries()) {
    const sql = readFileSync(join(migrationRoot, "database/stage4", file), "utf8");
    const checksum = createHash("sha256").update(sql).digest("hex");
    const previous = applied[index];
    if (previous) {
      if (previous.checksum !== checksum) throw Error("Stage IV migration checksum mismatch");
      continue;
    }
    const statements = sql.split("\n@@\n");
    if (index === 3 && ledger === webLedger) {
      const names = await db.query("SELECT TABLE_NAME name FROM information_schema.TABLES " +
        "WHERE TABLE_SCHEMA=DATABASE()") as { name: string }[];
      if (![...renamedTables, webLedger].every(name => names.some(row => row.name === name)) ||
          names.some(row => row.name.startsWith("stage4_")))
        throw Error("Incomplete Stage IV table rename");
      statements.shift();
    }
    for (const statement of statements) await db.query(statement);
    if (index === 3) ledger = webLedger;
    await db.query("INSERT INTO " + ledger + "(version,checksum) VALUES (?,?)", [index + 1, checksum]);
  }
  const tables = await db.query("SELECT TABLE_NAME name, ENGINE engine FROM information_schema.TABLES " +
    "WHERE TABLE_SCHEMA=DATABASE()") as { name: string; engine: string }[];
  if (![...schemaTables, webLedger].every(name =>
    tables.some(row => row.name === name && row.engine === "InnoDB")) ||
      tables.some(row => row.name.startsWith("stage4_"))) throw Error("Incomplete Stage IV tables");
  const shapes = await db.query("SELECT TABLE_NAME name, GROUP_CONCAT(COLUMN_NAME ORDER BY ORDINAL_POSITION) columns " +
    "FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() GROUP BY TABLE_NAME") as
    { name: string; columns: string }[];
  if (!Object.entries(columns).every(([name, fields]) => shapes.some(row => row.name === name && row.columns === fields)))
    throw Error("Stage IV table layout does not match its catalog");
  const procedures = await db.query("SELECT ROUTINE_NAME name FROM information_schema.ROUTINES " +
    "WHERE ROUTINE_SCHEMA=DATABASE() AND SECURITY_TYPE='DEFINER' AND ROUTINE_TYPE='PROCEDURE'") as { name: string }[];
  if (!routines.every(name => procedures.some(row => row.name === name))) throw Error("Incomplete Stage IV routines");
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

async function runRecordInventory() {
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

async function runDatabaseOperation(mode: DbOperationMode) {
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

// Migration-only path for a disposable isolated upgrade rehearsal, never for
// the active service database. No bootstrap, grants or runtime state writes.
async function runUpgradeSchema(args: string[]) {
  const [socket, name, installationId, nativeBinary, source, productionDatadir] = args;
  if (process.geteuid?.() !== 0 || args.length !== 6 ||
      !socket || !/^\/run\/(?:[a-zA-Z0-9_-]+\/)+[a-zA-Z0-9_.-]+\.sock$/.test(socket) ||
      !name || !/^[a-z][a-z0-9_]{0,26}$/.test(name) ||
      ["mysql", "sys", "information_schema", "performance_schema", "dc24h_stage4_test"].includes(name) ||
      !installationId || !/^[0-9a-f]{64}$/.test(installationId) ||
      !nativeBinary?.startsWith("/") || !source?.startsWith("/") || !productionDatadir?.startsWith("/"))
    throw Error("Invalid upgrade rehearsal arguments");
  const db = await mariadb.createConnection({ socketPath: socket, user: "root",
    database: name, connectTimeout: 3000, socketTimeout: 30000 });
  const scratch = mkdtempSync("/run/dc24h-upgrade-schema-");
  try {
    const rows = await db.query("SELECT @@skip_networking network, @@log_bin binlog, " +
      "@@event_scheduler events, @@datadir datadir, @@socket socket") as
      { network: number; binlog: number; events: string; datadir: string; socket: string }[];
    if (Number(rows[0]?.network) !== 1 || Number(rows[0]?.binlog) !== 0 ||
        !["OFF", "DISABLED"].includes(String(rows[0]?.events).toUpperCase()) ||
        !rows[0] || realpathSync(rows[0].datadir) === realpathSync(productionDatadir) ||
        realpathSync(rows[0].socket) !== realpathSync(socket))
      throw Error("Upgrade rehearsal requires isolated MariaDB");
    const schemas = await db.query("SELECT SCHEMA_NAME name FROM information_schema.SCHEMATA") as { name: string }[];
    if (schemas.some(row => !["mysql", "sys", "information_schema", "performance_schema", name].includes(row.name)))
      throw Error("Upgrade rehearsal contains unexpected databases");
    await verifyInstallation(db, installationId);
    const secret = join(scratch, "sql.password");
    publish(secret, safeToken()); // root authentication uses the isolated Unix socket
    publish(join(scratch, "native.ini"), nativeConfig({ socketPath: socket, host: "127.0.0.1", port: 3306 },
      name, "root", secret));
    command(nativeBinary, ["--config", join(scratch, "native.ini"), "--migrate-database"]);
    command(nativeBinary, ["--config", join(scratch, "native.ini"), "--database-status"]);
    await migrate(db, source);
  } finally {
    await db.end().catch(() => {});
    rmSync(scratch, { recursive: true, force: true });
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args[0] === "--upgrade-schema") {
    await runUpgradeSchema(args.slice(1));
    return;
  }
  if (args.length === 1 && !process.stdin.isTTY) {
    if (args[0] === "--record-inventory") {
      await runRecordInventory();
      return;
    }
    if (args[0] === "--inspect-db" || args[0] === "--export-users" ||
        args[0] === "--clear-db" || args[0] === "--import-users") {
      await runDatabaseOperation(args[0]);
      return;
    }
  }
  const fromInstaller = args.length === 1 && args[0] === "--stdin" && !process.stdin.isTTY;
  if (!fromInstaller && args.length && (args.length !== 2 || args[0] !== "--config"))
    throw Error("Usage: dc24h-stage4-init [--config /etc/dc24h/file.env | --stdin | --record-inventory | --inspect-db | --export-users | --clear-db | --import-users]");
  const config = loadBootstrap(fromInstaller ? undefined : args[1] ?? defaultConfig);
  const production = config.STAGE4_ENVIRONMENT === "production";
  const home = config.HUB_HOME;
  const hubState = home ? join(home, "hub/state") : "/var/lib/dc24h-stage3";
  const webPath = home ? join(home, "webadmin/mail") : "/var/lib/dc24h-stage4";
  const authPath = home ? join(home, "webadmin/auth") : "/var/lib/dc24h-stage4-auth";
  const state = home ? join(home, "webadmin/private") : production ? "/etc/dc24h" : "/etc/dc24h/stage4-test";
  const web = production ? uidGid("dc24h-webadmin") : { uid: 0, gid: 0 };
  const auth = production ? uidGid("dc24h-stage3") : { uid: 0, gid: 0 };
  if (production) {
    const units = ["dc24h.eu.service"];
    for (const prefix of ["dc24h", "dc24h-twilight"]) {
      units.push(`${prefix}-stage3-adcs.service`);
      for (const component of ["webadmin", "bridge", "auth"])
        units.push(`${prefix}-stage4-${component}.service`);
    }
    for (const unit of units) {
      const status = spawnSync("/usr/bin/systemctl", ["show", "-p", "ActiveState", "--value", unit],
        { encoding: "utf8", timeout: 5000 });
      if (status.status !== 0 || status.stdout.trim() !== "inactive")
        throw Error("Stop Stage IV services before provisioning");
    }
    privateDirectory(webPath, web.uid, web.gid);
    privateDirectory(authPath, auth.uid, auth.gid);
  }
  privateDirectory(state, 0, 0);
  const authDir = production ? authPath : state;
  const mailDir = production ? webPath : state;
  const authFile = join(authDir, "auth-db.password");
  const authPassword = config.externalDatabase ? config.MARIADB_APP_PASSWORD :
    existingSecret(authFile, auth.uid) ?? safeToken();
  const keyFile = join(state, "stage4-auth-key");
  const key = existingSecret(keyFile) ?? safeToken();
  publish(authFile, authPassword, auth.uid, auth.gid);
  publish(keyFile, key);

  const name = config.MARIADB_DATABASE;
  const endpoint: DbEndpoint = {
    socketPath: config.MARIADB_SOCKET || undefined,
    host: config.MARIADB_HOST,
    port: Number(config.MARIADB_PORT),
  };
  const migratorHost = sqlAccountHost(endpoint);
  const db = await mariadb.createConnection({ ...dbConnectionOptions(endpoint), user: config.MARIADB_ROOT_USERNAME,
    ...(config.externalDatabase ? { database: name } : {}),
    password: config.MARIADB_ROOT_PASSWORD, connectTimeout: 3000, socketTimeout: 15000 });
  const lock = "dc24h:stage4:init:" + name;
  let phase = "database provisioning";
  try {
    const lockResult = await db.query("SELECT GET_LOCK(?,0) acquired", [lock]) as { acquired: number }[];
    if (Number(lockResult[0]?.acquired) !== 1) throw Error("Bootstrap already in progress");
    if (!config.externalDatabase) {
      await db.query("CREATE DATABASE IF NOT EXISTS " + escaped(name) + " CHARACTER SET utf8mb4 COLLATE utf8mb4_bin");
      await db.query("USE " + escaped(name));
    }
    if (config.fromInstaller) await verifyInstallation(db, config.INSTALLATION_ID);
    const migrator = config.externalDatabase ? config.MARIADB_APP_USERNAME : "stage4_init_" + randomBytes(8).toString("hex");
    const scratch = mkdtempSync("/run/dc24h-stage4-init-");
    try {
      chmodSync(scratch, 0o700);
      const pass = config.externalDatabase ? config.MARIADB_APP_PASSWORD : safeToken();
      if (!config.externalDatabase) {
        await db.query("CREATE USER " + accountSQL(migrator, migratorHost) + " IDENTIFIED BY ?", [pass]);
        await db.query("GRANT ALL PRIVILEGES ON " + escaped(name) + ".* TO " + accountSQL(migrator, migratorHost));
      }
      publish(join(scratch, "sql.password"), pass);
      publish(join(scratch, "native.ini"), nativeConfig(endpoint, name, migrator, join(scratch, "sql.password")));
      phase = "native MariaDB migration";
      command(binary("dc24h"), ["--config", join(scratch, "native.ini"), "--migrate-database"]);
      command(binary("dc24h"), ["--config", join(scratch, "native.ini"), "--database-status"]);
      phase = "Stage IV schema";
      await migrate(db);
      await syncSchemaVersion(db, {
        schema_version: CURRENT_RELEASE_NAME,
        hub_version: CURRENT_HUB_VERSION,
        webadmin_version: CURRENT_WEBADMIN_VERSION,
      });
      phase = "Owner bootstrap";
      const webName = config.ADMIN_USERNAME;
      const hubName = config.sharedOwner ? webName : config.fromInstaller ? config.HUB_OWNER_USERNAME : undefined;
      let owner = "PRESERVED";
      if (!config.keepOwners) {
        const existing = await db.query("SELECT a.role, a.name, e.initial_owner, e.email, e.verified_at, " +
          "c.account_id credential FROM dc24h_accounts a LEFT JOIN dc24h_emails e ON e.account_id=a.id " +
          "LEFT JOIN dc24h_account_credentials c ON c.account_id=a.id " +
          "WHERE a.role='owner' OR LOWER(CONVERT(a.name USING utf8mb4)) IN (?,?)",
          [webName.toLowerCase(), (hubName ?? webName).toLowerCase()]) as
          { role: Buffer; name: Buffer; initial_owner: number | null; email: string | null; credential: bigint | null;
            verified_at: bigint | null }[];
        const webRows = existing.filter(row => row.initial_owner === 1);
        const hubRows = existing.filter(row => row.initial_owner !== 1);
        const webOwner = webRows[0];
        const hubOwner = hubRows[0];
        if (webRows.length > 1 || hubRows.length > 1 || (config.sharedOwner && hubRows.length > 0) ||
            (webOwner && (webOwner.role.toString() !== "owner" || webOwner.name.toString() !== webName ||
              webOwner.email !== config.ADMIN_EMAIL || !webOwner.credential)) ||
            (hubOwner && (!hubName || hubOwner.role.toString() !== "owner" || hubOwner.name.toString() !== hubName ||
              hubOwner.email !== null || !hubOwner.credential)))
          throw Error("Existing Owner requires an audited operator migration");
        owner = webOwner && webOwner.verified_at !== null ? "PASS" : "PENDING";
        const bootstrapOwner = (flag: string, accountName: string, secret: string, email?: string) => {
          const passwordFile = join(scratch, "owner.password");
          const emailFile = join(scratch, "owner.email");
          publish(passwordFile, secret);
          if (email) publish(emailFile, email);
          try {
            command(binary("dc24h-owner"), ["--config", join(scratch, "native.ini"), flag, accountName,
              "--password-file", passwordFile, ...(email ? ["--email-file", emailFile] : []), "--confirm-stopped"]);
          } finally {
            unlinkSync(passwordFile);
            if (email) unlinkSync(emailFile);
          }
        };
        if (!webOwner) {
          if (!config.ADMIN_INITIAL_PASSWORD) throw Error("ADMIN_INITIAL_PASSWORD is required for a fresh database");
          bootstrapOwner("--stage4-bootstrap", webName, config.ADMIN_INITIAL_PASSWORD, config.ADMIN_EMAIL);
        }
        if (hubName && !hubOwner && !config.sharedOwner) {
          phase = "Hub Owner bootstrap";
          if (!config.HUB_OWNER_PASSWORD) throw Error("HUB_OWNER_PASSWORD is required for a fresh database");
          bootstrapOwner("--bootstrap", hubName, config.HUB_OWNER_PASSWORD);
        }
        if (hubName && (config.sharedOwner || config.OWNER_ADC_CID)) {
          // New shared Owners authenticate with the account password over ADCS.
          // Their CID is verified by the hub at login and never enrolled in SQL.
          // Legacy independent Owners keep explicit nickname/CID enrollment.
          const sessionCid = config.sharedOwner && !config.OWNER_ADC_CID;
          phase = "Hub Owner credential";
          const enrolled = await db.query("SELECT i.nickname, i.cid, LEFT(c.secret,9) AS format FROM dc24h_account_adc_credentials c " +
            "JOIN dc24h_accounts a ON a.id=c.account_id LEFT JOIN dc24h_account_identities i ON i.account_id=a.id " +
            "WHERE a.name=? AND a.role='owner'", [hubName]) as { nickname: Buffer | null; cid: Buffer | null; format: Buffer }[];
          if (enrolled.length) {
            const row = enrolled[0]!;
            const compatible = sessionCid
              ? row.format.toString() === "DC24HADC2" && row.nickname === null && row.cid === null
              : row.format.toString() === "DC24HADC1" && row.nickname?.toString() === hubName &&
                row.cid?.toString() === config.OWNER_ADC_CID;
            if (!compatible) throw Error("Existing Owner requires an audited operator migration");
          } else {
            const adcKey = join(hubState, "adc.key");
            const password = config.sharedOwner ? config.ADMIN_INITIAL_PASSWORD : config.HUB_OWNER_PASSWORD;
            if (!password || !existingSecret(adcKey, auth.uid)) throw Error("Hub ADC key is missing");
            const hubScratch = mkdtempSync("/run/dc24h-stage4-init-hub-");
            try {
              chownSync(hubScratch, auth.uid, auth.gid);
              chmodSync(hubScratch, 0o700);
              const sqlPassword = join(hubScratch, "sql.password");
              const ownerPassword = join(hubScratch, "owner.password");
              publish(sqlPassword, pass, auth.uid, auth.gid);
              publish(join(hubScratch, "native.ini"), nativeConfig(endpoint, name, migrator, sqlPassword), auth.uid, auth.gid);
              publish(ownerPassword, password, auth.uid, auth.gid);
              command(binary("dc24h-owner"), ["--config", join(hubScratch, "native.ini"),
                "--hub-enroll-owner", hubName,
                ...(sessionCid ? ["--session-cid"] : ["--nickname", hubName, "--cid", config.OWNER_ADC_CID]),
                "--adc-key-file", adcKey, "--password-file", ownerPassword,
                ...(config.sharedOwner ? ["--share-webadmin-owner"] : []), "--confirm-stopped"], auth);
            } finally { rmSync(hubScratch, { recursive: true, force: true }); }
          }
        }
      }
      phase = "least-privilege SQL grants";
      const authUser = config.externalDatabase ? config.MARIADB_APP_USERNAME : config.MARIADB_APP_USERNAME + "_auth";
      if (!config.externalDatabase) {
        await account(db, name, config.MARIADB_APP_USERNAME, config.MARIADB_APP_PASSWORD, [
          ...webTables.map(tableName => table(tableName, "SELECT, INSERT, UPDATE, DELETE")),
          table(passwordResetsTable, "SELECT, INSERT, UPDATE, DELETE"),
          table("dc24h_accounts", "SELECT"), table("dc24h_emails", "SELECT"),
          table(sessionSettingsTable, "SELECT"),
          table("dc24h_audit", "INSERT"), table("dc24h_webadmin_schema_migrations", "SELECT"),
          ...inventoryTables.map(tableName => table(tableName, "SELECT")),
          ...routines.map(routine),
        ], endpoint);
        await account(db, name, authUser, authPassword, [
          ...readOnlyTables.map(tableName => table(tableName, "SELECT")),
          table("dc24h_accounts", "SELECT, INSERT, UPDATE"), table("dc24h_account_credentials", "SELECT, INSERT, UPDATE"),
          table("dc24h_account_adc_credentials", "SELECT, DELETE"),
          table("dc24h_audit_events", "SELECT, INSERT, UPDATE (`outcome`)"),
          table("dc24h_bans", "SELECT, INSERT, UPDATE"),
          table("dc24h_emails", "SELECT"), table("dc24h_sessions", "SELECT, UPDATE (`expires_at`)"),
          table(passwordResetsTable, "SELECT, DELETE"),
          table(sessionSettingsTable, "SELECT, UPDATE (`session_idle_seconds`)"),
        ], endpoint);
        if (config.fromInstaller) {
          await account(db, name, config.MARIADB_HUB_USERNAME, config.MARIADB_HUB_PASSWORD,
            [...[...readOnlyTables, "dc24h_accounts", "dc24h_account_identities",
              "dc24h_account_adc_credentials", "dc24h_installed_releases", "dc24h_schema_versions",
              "dc24h_account_credentials", "dc24h_emails", "dc24h_sessions"]
              .map(tableName => table(tableName, "SELECT")),
              table("dc24h_bans", "SELECT, INSERT, UPDATE"), table("dc24h_audit_events", "SELECT, INSERT, UPDATE")], endpoint, true,
            config.MARIADB_HUB_UPDATE_PASSWORD === "true");
        }
      }
      phase = "private runtime configuration";
      const apiToken = join(authDir, "api.token");
      publish(apiToken, existingSecret(apiToken, auth.uid) ?? safeToken(), auth.uid, auth.gid);
      publish(join(authDir, "auth.ini"),
        nativeConfig(endpoint, name, authUser, authFile, apiToken), auth.uid, auth.gid);
      const runtimePath = join(state, "stage4-runtime.json");
      const keepSmtp = config.keepOwners && !config.replaceSmtp;
      const mailFrom = keepSmtp ?
        (JSON.parse(readFileSync(runtimePath, "utf8")) as { mailFrom?: string }).mailFrom : config.SMTP_FROM;
      if (!keepSmtp) publish(join(mailDir, ".msmtprc"), msmtpConfig(config), web.uid, web.gid);
      withPinnedPrivateParent(runtimePath, () => publish(runtimePath,
        JSON.stringify({
          environment: config.STAGE4_ENVIRONMENT, database: name,
          ...(endpoint.socketPath ? { socketPath: endpoint.socketPath } : { host: endpoint.host, port: endpoint.port }),
          user: config.MARIADB_APP_USERNAME, password: config.MARIADB_APP_PASSWORD, key,
          origin: config.fromInstaller ? config.publicOrigin : undefined,
          ...(config.externalDatabase ? { externalDatabase: true, allowHttp: config.allowHttp, mailFrom } : {}),
        }) + "\n"));
      if (production) publish(join(state, "stage4-activation.env"),
        "DC24H_STAGE4_STARTUP_ACK=OWNER_WEBADMIN_PUBLIC_ACTIVATION_GO\n" +
        `DC24H_STAGE4_ORIGIN=${config.publicOrigin}\n`);
      const result = { environment: config.STAGE4_ENVIRONMENT, database: name, schema: "PASS",
        schema_version: CURRENT_RELEASE_NAME, sql_grants: config.externalDatabase ? "PRECONFIGURED" : "PASS", administrator: "PASS",
        administrator_email: owner, hub_owner: hubName ? "PASS" : "NOT REQUESTED", smtp_delivery: "NOT TESTED" };
      process.stdout.write(JSON.stringify(result) + "\n");
    } finally {
      try {
        if (!config.externalDatabase) await db.query("DROP USER IF EXISTS " + accountSQL(migrator, migratorHost));
      }
      finally { rmSync(scratch, { recursive: true, force: true }); }
    }
  } catch (error) {
    // The connector can include SQL text and parameters in errors. Only
    // predefined phase names, numeric server codes and fixed diagnostics leave here.
    if (error instanceof Error && (/^(?:Existing Owner|ADMIN_INITIAL_PASSWORD|HUB_OWNER_PASSWORD)/.test(error.message) ||
        error.message === "Installer database belongs to another installation")) throw error;
    const errno = (error as { errno?: unknown }).errno;
    throw Error(phase + " failed" + (Number.isInteger(errno) ? " (MariaDB " + errno + ")" : ""));
  } finally {
    await db.query("DO RELEASE_LOCK(?)", [lock]).catch(() => {});
    await db.end().catch(() => {});
  }
}

main().catch(error => {
  const message = typeof error?.message === "string" ? error.message : "";
  const safe = /^(?:Invalid bootstrap (?:field [A-Z0-9_]+|input length)|Invalid or repeated bootstrap field|Invalid database (?:name|operation .*)|Invalid inventory .*|Inventory requires .*|Invalid installation_id|Invalid release metadata|Invalid git_commit|Invalid installed files list|Invalid file .*|Invalid (?:or duplicate )?installed_path|Invalid source_path|Invalid sha256 .*|Bootstrap requires (?:root|a private config under \/etc\/dc24h)|Unsafe bootstrap .*|Bootstrap file changed during reading|Stage IV Apache site (?:is missing|does not match the selected Origin)|Unsafe Stage IV Apache site|Use distinct Stage IV credentials|Usage:.*|Stop Stage IV services before provisioning|Existing Owner requires an audited operator migration|ADMIN_INITIAL_PASSWORD is required for a fresh database|HUB_OWNER_PASSWORD is required for a fresh database|Hub ADC key is missing|Installer database belongs to another installation|[A-Za-z -]+ failed(?: \(MariaDB [0-9]+\))?)$/.test(message);
  process.stderr.write("Stage IV initialization FAIL: " + (safe ? message : "private input or connection error") + "\n");
  process.exitCode = 1;
});
