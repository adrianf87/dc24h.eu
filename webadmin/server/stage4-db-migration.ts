import type { Connection } from "mariadb";
import {
  asString, assertSafeDatabaseName, escaped, IMPORTABLE_ROLES, VALID_BAN_KINDS, VALID_STATUSES,
  type ClearDatabaseResult, type DatabaseInspection, type ExportedAccount, type ExportedBan,
  type ExportedCredential, type ExportedEmail, type ExportedIdentity, type ExportedUserData,
} from "./stage4-db-rows.ts";
export { type DatabaseInspection, type ExportedAccount, type ExportedCredential, type ExportedEmail, type ExportedIdentity, type ExportedBan, type ExportedUserData, type ClearDatabaseResult, type ImportUsersResult } from "./stage4-db-rows.ts";
export { importExportedUsers } from "./stage4-db-import.ts";

export async function inspectExistingDatabase(
  db: Connection,
  database: string,
  installationId?: string,
): Promise<DatabaseInspection> {
  assertSafeDatabaseName(database);
  const schemas = await db.query(
    "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=?",
    [database],
  ) as unknown[];
  if (!schemas.length) {
    return {
      exists: false,
      is_same_installation: false,
      table_count: 0,
      view_count: 0,
      routine_count: 0,
      event_count: 0,
      has_dc24h_accounts: false,
      non_owner_accounts: 0,
    };
  }
  const tables = await db.query(
    "SELECT TABLE_NAME name, TABLE_TYPE type FROM information_schema.TABLES WHERE TABLE_SCHEMA=?",
    [database],
  ) as { name: string; type: string }[];
  const routines = await db.query(
    "SELECT ROUTINE_NAME name FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA=?",
    [database],
  ) as unknown[];
  const events = await db.query(
    "SELECT EVENT_NAME name FROM information_schema.EVENTS WHERE EVENT_SCHEMA=?",
    [database],
  ) as unknown[];

  const baseTables = tables.filter(row => row.type !== "VIEW");
  const views = tables.filter(row => row.type === "VIEW");
  let isSameInstallation = false;
  if (installationId && baseTables.some(row => row.name === "dc24h_installation")) {
    const owners = await db.query(
      `SELECT id FROM ${escaped(database)}.dc24h_installation LIMIT 2`,
    ) as { id: string }[];
    if (owners.length === 1 && owners[0]!.id === installationId) isSameInstallation = true;
  }
  const hasAccounts = baseTables.some(row => row.name === "dc24h_accounts");
  let nonOwnerAccounts = 0;
  if (hasAccounts) {
    try {
      const rows = await db.query(
        `SELECT COUNT(*) n FROM ${escaped(database)}.dc24h_accounts WHERE role <> 'owner'`,
      ) as { n: number | bigint }[];
      nonOwnerAccounts = Number(rows[0]?.n ?? 0);
    } catch {
      nonOwnerAccounts = 0;
    }
  }
  return {
    exists: true,
    is_same_installation: isSameInstallation,
    table_count: baseTables.length,
    view_count: views.length,
    routine_count: routines.length,
    event_count: events.length,
    has_dc24h_accounts: hasAccounts,
    non_owner_accounts: nonOwnerAccounts,
  };
}

export async function exportExistingUsers(
  db: Connection,
  database: string,
): Promise<ExportedUserData> {
  assertSafeDatabaseName(database);
  const tables = await db.query(
    "SELECT TABLE_NAME name FROM information_schema.TABLES WHERE TABLE_SCHEMA=? AND TABLE_TYPE='BASE TABLE'",
    [database],
  ) as { name: string }[];
  const tableSet = new Set(tables.map(row => row.name));
  const empty: ExportedUserData = { accounts: [], credentials: [], emails: [], identities: [], bans: [] };
  if (!tableSet.has("dc24h_accounts")) return empty;

  const accountRows = await db.query(
    `SELECT id, name, role, status, created_at, updated_at, last_login_at, revision ` +
    `FROM ${escaped(database)}.dc24h_accounts ORDER BY id`,
  ) as {
    id: number | bigint; name: Buffer | string; role: Buffer | string; status: Buffer | string;
    created_at: number | bigint; updated_at: number | bigint;
    last_login_at: number | bigint | null; revision: number | bigint;
  }[];

  const importedIds = new Set<string>();
  const accounts: ExportedAccount[] = [];
  for (const row of accountRows) {
    const role = asString(row.role);
    const status = asString(row.status);
    if (!IMPORTABLE_ROLES.has(role) || !VALID_STATUSES.has(status)) continue;
    const oldId = String(row.id);
    importedIds.add(oldId);
    accounts.push({
      old_id: oldId,
      name: asString(row.name),
      role,
      status,
      created_at: Number(row.created_at),
      updated_at: Number(row.updated_at),
      last_login_at: row.last_login_at === null ? null : Number(row.last_login_at),
      revision: Math.max(1, Number(row.revision)),
    });
  }

  const credentials: ExportedCredential[] = [];
  if (tableSet.has("dc24h_account_credentials") && importedIds.size) {
    const credRows = await db.query(
      `SELECT account_id, verifier, created_at FROM ${escaped(database)}.dc24h_account_credentials ORDER BY account_id`,
    ) as { account_id: number | bigint; verifier: Buffer; created_at: number | bigint }[];
    for (const row of credRows) {
      const oldAccountId = String(row.account_id);
      if (!importedIds.has(oldAccountId)) continue;
      credentials.push({
        old_account_id: oldAccountId,
        verifier_base64: Buffer.from(row.verifier).toString("base64"),
        created_at: Number(row.created_at),
      });
    }
  }

  const emails: ExportedEmail[] = [];
  const emailTable = tableSet.has("dc24h_emails") ? "dc24h_emails" :
    tableSet.has("stage4_emails") ? "stage4_emails" : null;
  if (emailTable && importedIds.size) {
    const emailRows = await db.query(
      `SELECT account_id, email, initial_owner, verified_at FROM ${escaped(database)}.${escaped(emailTable)} ORDER BY account_id`,
    ) as {
      account_id: number | bigint; email: string;
      initial_owner: number | null; verified_at: number | bigint | null;
    }[];
    for (const row of emailRows) {
      const oldAccountId = String(row.account_id);
      if (!importedIds.has(oldAccountId) || row.initial_owner === 1) continue;
      emails.push({
        old_account_id: oldAccountId,
        email: String(row.email).toLowerCase(),
        verified_at: row.verified_at === null ? null : Number(row.verified_at),
      });
    }
  }

  const identities: ExportedIdentity[] = [];
  if (tableSet.has("dc24h_account_identities") && importedIds.size) {
    const idRows = await db.query(
      `SELECT account_id, nickname, cid, created_at FROM ${escaped(database)}.dc24h_account_identities ORDER BY account_id`,
    ) as { account_id: number | bigint; nickname: Buffer | string; cid: Buffer | string; created_at: number | bigint }[];
    for (const row of idRows) {
      const oldAccountId = String(row.account_id);
      if (!importedIds.has(oldAccountId)) continue;
      identities.push({
        old_account_id: oldAccountId,
        nickname: asString(row.nickname),
        cid: asString(row.cid),
        created_at: Number(row.created_at),
      });
    }
  }

  const bans: ExportedBan[] = [];
  if (tableSet.has("dc24h_bans")) {
    const banRows = await db.query(
      `SELECT kind, subject, reason, created_at, expires_at, created_by, revoked_at, revoked_by, revision ` +
      `FROM ${escaped(database)}.dc24h_bans ORDER BY id`,
    ) as {
      kind: Buffer | string; subject: Buffer | string; reason: Buffer | string;
      created_at: number | bigint; expires_at: number | bigint | null;
      created_by: number | bigint; revoked_at: number | bigint | null;
      revoked_by: number | bigint | null; revision: number | bigint;
    }[];
    for (const row of banRows) {
      const kind = asString(row.kind);
      if (!VALID_BAN_KINDS.has(kind)) continue;
      bans.push({
        kind,
        subject: asString(row.subject),
        reason: asString(row.reason),
        created_at: Number(row.created_at),
        expires_at: row.expires_at === null ? null : Number(row.expires_at),
        old_created_by: String(row.created_by),
        revoked_at: row.revoked_at === null ? null : Number(row.revoked_at),
        old_revoked_by: row.revoked_by === null ? null : String(row.revoked_by),
        revision: Math.max(1, Number(row.revision)),
      });
    }
  }

  return { accounts, credentials, emails, identities, bans };
}

export async function clearExistingDatabase(
  db: Connection,
  database: string,
): Promise<ClearDatabaseResult> {
  assertSafeDatabaseName(database);
  await db.query("USE " + escaped(database));

  const events = await db.query(
    "SELECT EVENT_NAME name FROM information_schema.EVENTS WHERE EVENT_SCHEMA=?",
    [database],
  ) as { name: string }[];
  for (const row of events) {
    await db.query("DROP EVENT IF EXISTS " + escaped(row.name));
  }

  const routines = await db.query(
    "SELECT ROUTINE_NAME name, ROUTINE_TYPE type FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA=?",
    [database],
  ) as { name: string; type: string }[];
  for (const row of routines) {
    const kind = row.type === "FUNCTION" ? "FUNCTION" : "PROCEDURE";
    await db.query(`DROP ${kind} IF EXISTS ${escaped(row.name)}`);
  }

  const tables = await db.query(
    "SELECT TABLE_NAME name, TABLE_TYPE type FROM information_schema.TABLES WHERE TABLE_SCHEMA=?",
    [database],
  ) as { name: string; type: string }[];
  const views = tables.filter(row => row.type === "VIEW");
  const baseTables = tables.filter(row => row.type !== "VIEW");

  await db.query("SET FOREIGN_KEY_CHECKS=0");
  try {
    for (const row of views) {
      await db.query("DROP VIEW IF EXISTS " + escaped(row.name));
    }
    for (const row of baseTables) {
      await db.query("DROP TABLE IF EXISTS " + escaped(row.name));
    }
  } finally {
    await db.query("SET FOREIGN_KEY_CHECKS=1").catch(() => {});
  }

  return {
    dropped_tables: baseTables.length,
    dropped_views: views.length,
    dropped_routines: routines.length,
    dropped_events: events.length,
  };
}
