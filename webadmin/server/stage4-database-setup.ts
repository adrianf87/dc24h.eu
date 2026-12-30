import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import mariadb, { type Connection } from "mariadb";
import { stage4Migrations } from "./stage4-store.ts";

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

export type DbEndpoint = { socketPath?: string; host: string; port: number };
export const dbConnectionOptions = (endpoint: DbEndpoint) =>
  endpoint.socketPath ? { socketPath: endpoint.socketPath } : { host: endpoint.host, port: endpoint.port };
export const sqlAccountHost = (endpoint: DbEndpoint) =>
  endpoint.socketPath ? "localhost" : (endpoint.host === "127.0.0.1" || endpoint.host === "localhost" ? "127.0.0.1" : "%");

type Grant = { target: string; privileges: string };
const table = (name: string, privileges: string): Grant => ({ target: name, privileges });
const routine = (name: string): Grant => ({ target: "PROCEDURE " + name, privileges: "EXECUTE" });
export const accountSQL = (user: string, host = "localhost") => "'" + user + "'@'" + host + "'";
export const escaped = (name: string) => "`" + name + "`";

function grantPrivileges(value: string): string[] {
  // SHOW GRANTS can return the columns in a different order than GRANT.
  return value.split(/,(?![^()]*\))/).map(part => {
    const privilege = part.trim();
    const columns = /^([A-Z]+) \((`[a-z0-9_]+`(?:,\s*`[a-z0-9_]+`)*)\)$/.exec(privilege);
    if (!columns) return privilege;
    return columns[1] + " (" + columns[2]!.split(",").map(column => column.trim()).sort().join(", ") + ")";
  });
}

async function account(db: Connection, database: string, user: string, password: string, grants: Grant[],
  endpoint: DbEndpoint, allowExistingDbGrants = false, updatePasswordIfExists = false) {
  const allowed = new Map(grants.map(({ target, privileges }) => {
    const isRoutine = target.startsWith("PROCEDURE ");
    const qualified = escaped(database) + "." + escaped(target.replace(/^PROCEDURE /, ""));
    return [(isRoutine ? "PROCEDURE " : "") + qualified, grantPrivileges(privileges)];
  }));
  const legacy = new Map(grants.flatMap(({ target, privileges }) => {
    const old = legacyTable(target);
    return old ? [[escaped(database) + "." + escaped(old), grantPrivileges(privileges)] as const] : [];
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
    const rights = match ? grantPrivileges(match[1]!) : [];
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

const gatewayGrants = [
  ...webTables.map(tableName => table(tableName, "SELECT, INSERT, UPDATE, DELETE")),
  table(passwordResetsTable, "SELECT, INSERT, UPDATE, DELETE"),
  table("dc24h_accounts", "SELECT"), table("dc24h_emails", "SELECT"),
  table(sessionSettingsTable, "SELECT"),
  table("dc24h_audit", "INSERT"), table("dc24h_webadmin_schema_migrations", "SELECT"),
  table("dc24h_moderation_mail_preferences", "SELECT"),
  table("dc24h_moderation_mail", "SELECT, UPDATE (`state`, `attempted_at`)"),
  ...inventoryTables.map(tableName => table(tableName, "SELECT")),
  ...routines.map(routine),
];

const authorityGrants = [
  ...readOnlyTables.map(tableName => table(tableName, "SELECT")),
  table("dc24h_accounts", "SELECT, INSERT, UPDATE"), table("dc24h_account_credentials", "SELECT, INSERT, UPDATE"),
  table("dc24h_account_identities", "SELECT"),
  table("dc24h_account_adc_credentials", "SELECT, DELETE"),
  table("dc24h_audit_events", "SELECT, INSERT, UPDATE (`outcome`)"),
  table("dc24h_live_kick_audit", "SELECT, INSERT, UPDATE (`outcome`)"),
  table("dc24h_live_kick_details", "SELECT, INSERT, UPDATE (`result`, `resolved_at`)"),
  table("dc24h_ban_requests", "SELECT, INSERT"),
  table("dc24h_ban_replacements", "SELECT, INSERT"),
  table("dc24h_ban_plans", "SELECT, INSERT, UPDATE"),
  table("dc24h_ban_reviews", "SELECT, INSERT, UPDATE"),
  table("dc24h_account_restrictions", "SELECT, INSERT, UPDATE"),
  table("dc24h_moderation_cases", "SELECT, INSERT, UPDATE"),
  table("dc24h_moderation_case_events", "SELECT, INSERT, UPDATE"),
  table("dc24h_moderation_settings", "SELECT, INSERT, UPDATE"),
  table("dc24h_moderation_redirects", "SELECT, INSERT, UPDATE"),
  table("dc24h_moderation_duties", "SELECT, INSERT, UPDATE"),
  table("dc24h_ban_ip_exceptions", "SELECT, INSERT, UPDATE"),
  table("dc24h_moderation_mail_preferences", "SELECT, INSERT, UPDATE"),
  table("dc24h_moderation_mail", "SELECT, INSERT, UPDATE (`state`, `attempted_at`)"),
  table("dc24h_bans", "SELECT, INSERT, UPDATE"),
  table("dc24h_emails", "SELECT"), table("dc24h_sessions", "SELECT, UPDATE (`expires_at`)"),
  table(passwordResetsTable, "SELECT, DELETE"),
  table(sessionSettingsTable, "SELECT, UPDATE (`session_idle_seconds`)"),
];

const hubGrants = [
  ...[...readOnlyTables, "dc24h_accounts", "dc24h_account_identities", "dc24h_account_adc_credentials",
    "dc24h_installed_releases", "dc24h_schema_versions", "dc24h_account_credentials", "dc24h_emails", "dc24h_sessions"]
    .map(name => table(name, "SELECT")),
  table("dc24h_bans", "SELECT, INSERT, UPDATE"), table("dc24h_audit_events", "SELECT, INSERT, UPDATE"),
  table("dc24h_live_kick_audit", "SELECT, INSERT, UPDATE (`outcome`)"),
  table("dc24h_live_kick_details", "SELECT, INSERT, UPDATE (`result`, `resolved_at`)"),
  table("dc24h_ban_requests", "SELECT, INSERT"),
  table("dc24h_ban_replacements", "SELECT, INSERT"),
  table("dc24h_ban_plans", "SELECT, INSERT, UPDATE"),
  table("dc24h_ban_reviews", "SELECT, INSERT, UPDATE"),
  table("dc24h_account_restrictions", "SELECT, INSERT, UPDATE"),
  table("dc24h_moderation_cases", "SELECT, INSERT, UPDATE"),
  table("dc24h_moderation_case_events", "SELECT, INSERT, UPDATE"),
  table("dc24h_moderation_settings", "SELECT, INSERT, UPDATE"),
  table("dc24h_moderation_redirects", "SELECT, INSERT, UPDATE"),
  table("dc24h_moderation_duties", "SELECT, INSERT, UPDATE"),
  table("dc24h_ban_ip_exceptions", "SELECT, INSERT, UPDATE"),
  table("dc24h_moderation_mail_preferences", "SELECT, INSERT, UPDATE"),
  table("dc24h_moderation_mail", "SELECT, INSERT, UPDATE (`state`, `attempted_at`)"),
];

export function provisionStage4Gateway(db: Connection, database: string, user: string, password: string, endpoint: DbEndpoint) {
  return account(db, database, user, password, gatewayGrants, endpoint);
}

export function provisionStage4Authority(db: Connection, database: string, user: string, password: string, endpoint: DbEndpoint,
  readWebadminLedger = false) {
  // The native Windows authority also checks the WebAdmin ledger at startup.
  const grants = readWebadminLedger ? [...authorityGrants, table(webLedger, "SELECT")] : authorityGrants;
  return account(db, database, user, password, grants, endpoint);
}

export function provisionStage4Hub(db: Connection, database: string, user: string, password: string, endpoint: DbEndpoint,
  allowExistingDbGrants = false, updatePasswordIfExists = false) {
  return account(db, database, user, password, hubGrants, endpoint, allowExistingDbGrants, updatePasswordIfExists);
}

export async function migrateStage4Database(db: Connection, migrationRoot: string) {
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
