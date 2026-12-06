import type { Connection } from "mariadb";

const SYSTEM_DATABASES = new Set(["mysql", "sys", "information_schema", "performance_schema"]);
const IMPORTABLE_ROLES = new Set(["pinger", "registered", "vip", "moderator", "operator", "administrator"]);
const VALID_STATUSES = new Set(["disabled", "active"]);
const VALID_BAN_KINDS = new Set(["account", "cid", "ip"]);

const escaped = (identifier: string) => "`" + identifier.replace(/`/g, "``") + "`";
const asString = (value: string | Buffer | null | undefined): string =>
  value == null ? "" : Buffer.isBuffer(value) ? value.toString("utf8") : String(value);

export type DatabaseInspection = {
  exists: boolean;
  is_same_installation: boolean;
  table_count: number;
  view_count: number;
  routine_count: number;
  event_count: number;
  has_dc24h_accounts: boolean;
  non_owner_accounts: number;
};

export type ExportedAccount = {
  old_id: string;
  name: string;
  role: string;
  status: string;
  created_at: number;
  updated_at: number;
  last_login_at: number | null;
  revision: number;
};

export type ExportedCredential = {
  old_account_id: string;
  verifier_base64: string;
  created_at: number;
};

export type ExportedEmail = {
  old_account_id: string;
  email: string;
  verified_at: number | null;
};

export type ExportedIdentity = {
  old_account_id: string;
  nickname: string;
  cid: string;
  created_at: number;
};

export type ExportedBan = {
  kind: string;
  subject: string;
  reason: string;
  created_at: number;
  expires_at: number | null;
  old_created_by: string;
  revoked_at: number | null;
  old_revoked_by: string | null;
  revision: number;
};

export type ExportedUserData = {
  accounts: ExportedAccount[];
  credentials: ExportedCredential[];
  emails: ExportedEmail[];
  identities: ExportedIdentity[];
  bans: ExportedBan[];
};

export type ClearDatabaseResult = {
  dropped_tables: number;
  dropped_views: number;
  dropped_routines: number;
  dropped_events: number;
};

export type ImportUsersResult = {
  imported_accounts: number;
  skipped_accounts: number;
  imported_credentials: number;
  imported_emails: number;
  skipped_emails: number;
  imported_identities: number;
  skipped_identities: number;
  imported_bans: number;
  skipped_bans: number;
};

function assertSafeDatabaseName(database: string) {
  if (!/^[a-z][a-z0-9_]{0,26}$/.test(database) || SYSTEM_DATABASES.has(database))
    throw Error("Invalid database name");
}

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

export async function importExportedUsers(
  db: Connection,
  database: string,
  data: ExportedUserData,
): Promise<ImportUsersResult> {
  assertSafeDatabaseName(database);
  await db.query("USE " + escaped(database));

  const result: ImportUsersResult = {
    imported_accounts: 0,
    skipped_accounts: 0,
    imported_credentials: 0,
    imported_emails: 0,
    skipped_emails: 0,
    imported_identities: 0,
    skipped_identities: 0,
    imported_bans: 0,
    skipped_bans: 0,
  };

  await db.beginTransaction();
  try {
    const existingNames = new Set(
      (await db.query("SELECT name FROM dc24h_accounts") as { name: Buffer | string }[])
        .map(row => asString(row.name).toLowerCase()),
    );
    const existingEmails = new Set(
      (await db.query("SELECT email FROM dc24h_emails") as { email: string }[])
        .map(row => String(row.email).toLowerCase()),
    );
    const existingNicks = new Set<string>();
    const existingCids = new Set<string>();
    for (const row of await db.query("SELECT nickname, cid FROM dc24h_account_identities") as {
      nickname: Buffer | string; cid: Buffer | string;
    }[]) {
      existingNicks.add(asString(row.nickname));
      existingCids.add(asString(row.cid));
    }
    const ownerRows = await db.query(
      "SELECT id FROM dc24h_accounts WHERE role='owner' ORDER BY id LIMIT 1",
    ) as { id: number | bigint }[];
    const fallbackActorId = ownerRows[0] ? Number(ownerRows[0].id) : null;

    const idMap = new Map<string, number>();

    for (const account of data.accounts) {
      const lowerName = account.name.toLowerCase();
      if (!account.name || Buffer.byteLength(account.name) > 64 ||
          !IMPORTABLE_ROLES.has(account.role) || !VALID_STATUSES.has(account.status) ||
          existingNames.has(lowerName)) {
        result.skipped_accounts++;
        continue;
      }
      const inserted = await db.query(
        "INSERT INTO dc24h_accounts(name, role, status, created_at, updated_at, last_login_at, revision) " +
        "VALUES (?,?,?,?,?,?,?)",
        [account.name, account.role, account.status, account.created_at, account.updated_at,
          account.last_login_at, Math.max(1, account.revision)],
      ) as { insertId: number | bigint };
      const newId = Number(inserted.insertId);
      idMap.set(account.old_id, newId);
      existingNames.add(lowerName);
      result.imported_accounts++;
    }

    for (const cred of data.credentials) {
      const newId = idMap.get(cred.old_account_id);
      if (!newId) continue;
      const verifier = Buffer.from(cred.verifier_base64, "base64");
      if (verifier.length < 1 || verifier.length > 192) continue;
      await db.query(
        "INSERT INTO dc24h_account_credentials(account_id, verifier, created_at) VALUES (?,?,?)",
        [newId, verifier, cred.created_at],
      );
      result.imported_credentials++;
    }

    for (const entry of data.emails) {
      const newId = idMap.get(entry.old_account_id);
      const email = entry.email.toLowerCase();
      if (!newId || !email || email.length > 254 || existingEmails.has(email)) {
        result.skipped_emails++;
        continue;
      }
      await db.query(
        "INSERT INTO dc24h_emails(account_id, email, initial_owner, verified_at) VALUES (?,?,NULL,?)",
        [newId, email, entry.verified_at],
      );
      existingEmails.add(email);
      result.imported_emails++;
    }

    for (const identity of data.identities) {
      const newId = idMap.get(identity.old_account_id);
      if (!newId || !identity.nickname || Buffer.byteLength(identity.nickname) > 64 ||
          !/^[A-Z2-7]{38}[AIQY]$/.test(identity.cid) ||
          existingNicks.has(identity.nickname) || existingCids.has(identity.cid)) {
        result.skipped_identities++;
        continue;
      }
      await db.query(
        "INSERT INTO dc24h_account_identities(account_id, nickname, cid, created_at) VALUES (?,?,?,?)",
        [newId, identity.nickname, identity.cid, identity.created_at],
      );
      existingNicks.add(identity.nickname);
      existingCids.add(identity.cid);
      result.imported_identities++;
    }

    for (const ban of data.bans) {
      if (!VALID_BAN_KINDS.has(ban.kind) || !ban.subject || !ban.reason) {
        result.skipped_bans++;
        continue;
      }
      let subject = ban.subject;
      if (ban.kind === "account") {
        const mapped = idMap.get(ban.subject);
        if (!mapped) {
          result.skipped_bans++;
          continue;
        }
        subject = String(mapped);
      }
      const createdBy = idMap.get(ban.old_created_by) ?? fallbackActorId;
      const revokedBy = ban.old_revoked_by === null
        ? null
        : (idMap.get(ban.old_revoked_by) ?? fallbackActorId);
      if (!createdBy || (ban.revoked_at !== null && !revokedBy)) {
        result.skipped_bans++;
        continue;
      }
      await db.query(
        "INSERT INTO dc24h_bans(kind, subject, reason, created_at, expires_at, created_by, revoked_at, revoked_by, revision) " +
        "VALUES (?,?,?,?,?,?,?,?,?)",
        [ban.kind, subject, ban.reason, ban.created_at, ban.expires_at,
          createdBy, ban.revoked_at, revokedBy, Math.max(1, ban.revision)],
      );
      result.imported_bans++;
    }

    await db.commit();
    return result;
  } catch (error) {
    await db.rollback().catch(() => {});
    throw error;
  }
}
