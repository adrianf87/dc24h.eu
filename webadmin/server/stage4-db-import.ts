import type { Connection } from "mariadb";
import {
  asString, assertSafeDatabaseName, escaped, IMPORTABLE_ROLES, VALID_BAN_KINDS, VALID_STATUSES,
  type ExportedUserData, type ImportUsersResult,
} from "./stage4-db-rows.ts";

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
        .map(row => asString(row.name)),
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
    const fallbackActorId = ownerRows[0] ? String(ownerRows[0].id) : null;

    const idMap = new Map<string, string>();

    for (const account of data.accounts) {
      if (!account.name || Buffer.byteLength(account.name) > 64 ||
          !IMPORTABLE_ROLES.has(account.role) || !VALID_STATUSES.has(account.status) ||
          existingNames.has(account.name)) {
        result.skipped_accounts++;
        continue;
      }
      const inserted = await db.query(
        "INSERT INTO dc24h_accounts(name, role, status, created_at, updated_at, last_login_at, revision) " +
        "VALUES (?,?,?,?,?,?,?)",
        [account.name, account.role, account.status, account.created_at, account.updated_at,
          account.last_login_at, Math.max(1, account.revision)],
      ) as { insertId: number | bigint };
      idMap.set(account.old_id, String(inserted.insertId));
      existingNames.add(account.name);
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
        subject = mapped;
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
