import { createHash, createHmac, randomBytes, randomInt, timingSafeEqual } from "node:crypto";
import mariadb from "mariadb";
import type { Connection, PoolConnection, Pool } from "mariadb";
import { isSafeMailbox } from "./public-msmtp.ts";

export type Kind = "owner" | "login" | "register";
export type Identity = { id: string; role: string; status: string; revision: string };
export type RuntimeConfiguration = {
  allowHttp?: boolean;
  environment: "test" | "production";
  socketPath?: string; host?: string; port?: number;
  database: string; user: string; password: string; key: string;
  origin?: string;
  externalDatabase?: boolean;
  mailFrom?: string;
};
export const maxStage4SessionIdleSeconds = 43_200;
export const stage4Identifier = /^[a-z][a-z0-9_]{0,26}$/;
export const installerDatabase = (name: unknown): name is string =>
  typeof name === "string" && stage4Identifier.test(name) &&
  !["mysql", "sys", "information_schema", "performance_schema", "dc24h_stage4_test"].includes(name);
export const registrationTermsVersion = "1";
export const stage4Migrations = [
  "0001_tables.sql", "0002_activation.sql", "0003_configurable_owner_email.sql",
  "0004_dc24h_table_names.sql", "0005_webadmin_owner_login.sql",
  "0006_installation_inventory.sql", "0007_shared_owner_hub_login.sql",
  "0008_webadmin_session_idle_timeout.sql", "0009_webadmin_password_resets.sql",
  "0010_webadmin_session_idle_limit.sql", "0011_registration_terms.sql",
] as const;
type AccountRow = {
  id: bigint; revision: bigint; role: Buffer; status: Buffer; email: string; initial_owner: number | null;
  verified_at: bigint | null;
};
type SessionRow = AccountRow & { seen_at: bigint; expires_at: bigint; session_revision: bigint };
type ChallengeRow = {
  kind: Kind; account_id: bigint | null; revision: bigint | null; created_at: bigint;
  expires_at: bigint; code_mac: Buffer; attempts: number; delivered: number | boolean;
};
type Approval = { ticket: string; code: string; expires: number };
export const opaque = () => randomBytes(32).toString("hex");
export const validToken = (ticket: unknown): ticket is string =>
  typeof ticket === "string" && /^[0-9a-f]{64}$/.test(ticket);
const digest = (ticket: string) => createHash("sha256").update(ticket, "hex").digest();
export const stage4SessionDigest = (token: string) => digest(token).toString("hex");
const passwordResetDigest = (token: string) => createHash("sha256").update(token).digest();
const decode = (a: AccountRow): Identity => ({
  id: String(a.id), role: a.role.toString(), status: a.status.toString(), revision: String(a.revision),
});
type Query = Pick<Connection, "execute">;
const selectAccount = "SELECT a.id,a.revision,a.role,a.status,e.email,e.initial_owner,e.verified_at " +
  "FROM dc24h_accounts a JOIN dc24h_emails e ON e.account_id=a.id";
const invalidCode = (error: unknown) => [1062, 1644].includes(Number((error as { errno?: number }).errno));
const definiteWriteFailures = new WeakSet<object>();
export function markDefiniteWriteFailure(error: unknown): unknown {
  if (error && typeof error === "object") definiteWriteFailures.add(error);
  return error;
}
export function isDefiniteWriteFailure(error: unknown): boolean {
  return !!error && typeof error === "object" && definiteWriteFailures.has(error);
}

async function lockSessionIdleSeconds(db: Query) {
  const rows = await db.execute("SELECT session_idle_seconds FROM dc24h_webadmin_settings WHERE id=1 LOCK IN SHARE MODE") as
    { session_idle_seconds: number }[];
  const seconds = rows[0]?.session_idle_seconds;
  if (!Number.isInteger(seconds) || seconds < 1 || seconds > maxStage4SessionIdleSeconds) throw Error("Invalid WebAdmin session policy");
  return seconds;
}

export function openStage4Store(config: RuntimeConfiguration, now = Date.now) {
  const endpoint = config.socketPath
    ? { socketPath: config.socketPath }
    : { host: config.host ?? "127.0.0.1", port: config.port ?? 3306 };
  const pool = mariadb.createPool({
    ...endpoint, database: config.database, user: config.user, password: config.password,
    connectionLimit: 6, minimumIdle: 0, acquireTimeout: 2500, connectTimeout: 2000, socketTimeout: 3500,
  });
  const key = Buffer.from(config.key, "hex");
  const mac = (domain: string, token: string, value = "") => createHmac("sha256", key)
    .update(domain).update("\0").update(token).update("\0").update(value).digest();
  const csrf = (kind: string, token: string) => mac("csrf:" + kind, token).toString("hex");
  function isCsrf(kind: string, token: unknown, supplied: unknown) {
    return validToken(token) && validToken(supplied) &&
      timingSafeEqual(Buffer.from(csrf(kind, token), "hex"), Buffer.from(supplied, "hex"));
  }
  async function transaction<T>(fn: (db: PoolConnection) => Promise<T>): Promise<T> {
    let db: PoolConnection;
    try {
      db = await pool.getConnection();
    } catch (error) {
      throw markDefiniteWriteFailure(error);
    }
    let commitStarted = false;
    try {
      await db.beginTransaction();
      const result = await fn(db);
      commitStarted = true;
      await db.commit();
      return result;
    } catch (error) {
      if (commitStarted) throw error;
      try {
        await db.rollback();
      } catch {
        throw error;
      }
      throw markDefiniteWriteFailure(error);
    } finally { db.release(); }
  }
  async function audit(db: Query, event: string, account: string | null = null) {
    await db.execute("INSERT INTO dc24h_audit (at_time,account_id,event) VALUES (?,?,?)", [now(), account, event]);
  }
  async function cleanExpired(db: Query | Pool) {
    const at = now();
    await db.execute("DELETE FROM dc24h_challenges WHERE expires_at<=? LIMIT 500", [at]);
    await db.execute("DELETE FROM dc24h_password_resets WHERE expires_at<=? LIMIT 500", [at]);
    await db.execute("DELETE FROM dc24h_attempts WHERE expires_at<=? LIMIT 500", [at]);
    await db.execute("DELETE FROM dc24h_sessions WHERE expires_at<=? LIMIT 500", [at]);
  }
  async function allowed(buckets: [string, number, number][]) {
    return transaction(async db => {
      const at = now();
      let allow = true;
      for (const [label, limit, ttl] of buckets) {
        const id = mac("limiter", label);
        await db.execute("INSERT INTO dc24h_attempts(bucket,hits,expires_at) VALUES(?,1,?) " +
          "ON DUPLICATE KEY UPDATE hits=IF(expires_at<=?,1,LEAST(hits+1,65535)), " +
          "expires_at=IF(expires_at<=?,VALUES(expires_at),expires_at)", [id, at + ttl, at, at]);
        const rows = await db.execute("SELECT hits FROM dc24h_attempts WHERE bucket=?", [id]) as { hits: number }[];
        if (Number(rows[0]?.hits) > limit) {
          // The global bucket comes first, bounding storage even during an IP flood.
          allow = false;
          break;
        }
      }
      return allow;
    });
  }
  async function begin(db: Query, kind: Kind, identity?: Identity): Promise<Approval> {
    const ticket = opaque();
    const code = randomInt(0, 100_000_000).toString().padStart(8, "0");
    const created = now(), expires = created + 300_000;
    await db.execute("INSERT INTO dc24h_challenges(ticket,kind,account_id,revision,code_mac,created_at,expires_at) " +
      "VALUES (?,?,?,?,?,?,?)", [digest(ticket), kind, identity?.id ?? null, identity?.revision ?? null,
      mac("otp:" + kind, ticket, code), created, expires]);
    return { ticket, code, expires };
  }
  const readAccount = async (db: Query | Pool, id: string, lock = false) => {
    const rows = await db.execute(selectAccount + " WHERE a.id=?" + (lock ? " FOR UPDATE" : ""), [id]) as AccountRow[];
    return rows[0];
  };
  async function beginLogin(identity: Identity) {
    return transaction(async db => {
      const account = await readAccount(db, identity.id, true);
      if (!account || account.role.toString() === "pinger" || String(account.revision) !== identity.revision) return null;
      const pending = account.initial_owner === 1 && account.verified_at === null &&
        account.role.toString() === "owner";
      if (!pending && (account.verified_at === null || account.status.toString() !== "active")) return null;
      if (!isSafeMailbox(account.email)) return null;
      return { ...await begin(db, pending ? "owner" : "login", identity), email: account.email };
    });
  }
  async function beginPasswordReset(username: string) {
    return transaction(async db => {
      const [account] = await db.execute(selectAccount +
        " WHERE a.name=? AND a.status='active' AND a.role<>'pinger' AND e.verified_at IS NOT NULL FOR UPDATE",
        [Buffer.from(username)]) as AccountRow[];
      if (!account || !isSafeMailbox(account.email)) return null;
      const token = opaque(), created = now();
      await db.execute("INSERT INTO dc24h_password_resets " +
        "(token,account_id,revision,mailbox_digest,verified_at,created_at,expires_at) VALUES (?,?,?,?,?,?,?)",
      [passwordResetDigest(token), account.id, account.revision, createHash("sha256").update(account.email).digest(),
        account.verified_at, created, created + 900_000]);
      return { token, email: account.email };
    });
  }
  async function passwordResetDelivery(token: string, delivered: boolean) {
    if (delivered) {
      await pool.execute("UPDATE dc24h_password_resets SET delivered=TRUE WHERE token=? AND expires_at>?",
        [passwordResetDigest(token), now()]);
    } else {
      await pool.execute("DELETE FROM dc24h_password_resets WHERE token=?", [passwordResetDigest(token)]);
    }
  }
  async function beginRegistration(username: string, email: string, verifier: string, termsVersion: typeof registrationTermsVersion) {
    try {
      return await transaction(async db => {
        // Let the user start over with the current terms even before the expiry sweep.
        await db.execute("DELETE c FROM dc24h_challenges c JOIN dc24h_registrations r ON r.ticket=c.ticket " +
          "WHERE (c.expires_at<=? OR r.terms_version IS NULL OR r.terms_version<>?) AND (r.email=? OR r.username=?)",
          [now(), termsVersion, email, username]);
        const names = await db.execute("SELECT id FROM dc24h_accounts WHERE " +
          "LOWER(CONVERT(name USING utf8mb4))=LOWER(?) LIMIT 1", [username]) as unknown[];
        const emails = await db.execute("SELECT account_id FROM dc24h_emails WHERE email=?", [email]) as unknown[];
        if (names.length || emails.length) return null;
        const challenge = await begin(db, "register");
        await db.execute("INSERT INTO dc24h_registrations(ticket,username,email,verifier,terms_version) VALUES(?,?,?,?,?)",
          [digest(challenge.ticket), username, email, verifier, termsVersion]);
        return challenge;
      });
    } catch (error) {
      if (invalidCode(error)) return null;
      throw error;
    }
  }
  async function delivery(ticket: string, ok: boolean) {
    if (!ok) {
      await pool.execute("DELETE FROM dc24h_challenges WHERE ticket=?", [digest(ticket)]);
      return false;
    }
    const outcome = await pool.execute("UPDATE dc24h_challenges SET delivered=TRUE WHERE ticket=? AND expires_at>?",
      [digest(ticket), now()]) as { affectedRows: number };
    return outcome.affectedRows === 1;
  }
  async function verify(ticket: string, code: string, registration: boolean) {
    try {
      return await transaction(async db => {
        const id = digest(ticket);
        const rows = await db.execute("SELECT * FROM dc24h_challenges WHERE ticket=? FOR UPDATE", [id]) as ChallengeRow[];
        const challenge = rows[0], at = now();
        if (!challenge || (challenge.kind === "register") !== registration || !challenge.delivered ||
            at < Number(challenge.created_at) || at >= Number(challenge.expires_at) || challenge.attempts >= 5) return null;
        if (!timingSafeEqual(challenge.code_mac, mac("otp:" + challenge.kind, ticket, code))) {
          if (challenge.attempts >= 4) await db.execute("DELETE FROM dc24h_challenges WHERE ticket=?", [id]);
          else await db.execute("UPDATE dc24h_challenges SET attempts=attempts+1 WHERE ticket=?", [id]);
          return null;
        }
        if (registration) {
          await db.execute("CALL stage4_confirm_registration(?,?,?)", [id, at, registrationTermsVersion]);
          await db.execute("DELETE FROM dc24h_challenges WHERE ticket=?", [id]);
          return { registered: true } as const;
        }
        const idleSeconds = await lockSessionIdleSeconds(db);
        const accountId = String(challenge.account_id);
        let account = await readAccount(db, accountId, true);
        if (!account || account.revision !== challenge.revision) return null;
        if (challenge.kind === "owner") {
          await db.execute("CALL stage4_confirm_owner(?,?,?)", [accountId, account.revision, at]);
          await audit(db, "verify_email", accountId);
          account = await readAccount(db, accountId, true);
        }
        if (!account || account.role.toString() === "pinger" || account.verified_at === null || account.status.toString() !== "active") return null;
        await db.execute("DELETE FROM dc24h_challenges WHERE ticket=?", [id]);
        const issued = now();
        const token = opaque();
        await db.execute("INSERT INTO dc24h_sessions(token,account_id,revision,issued_at,seen_at,expires_at) " +
          "VALUES(?,?,?,?,?,?)", [digest(token), accountId, account.revision, issued, issued, issued + idleSeconds * 1000]);
        await audit(db, "login", accountId);
        return { token, identity: decode(account), idleSeconds };
      });
    } catch (error) {
      if (invalidCode(error)) return null;
      throw error;
    }
  }
  async function session(token: string) {
    const id = digest(token);
    let rows: SessionRow[];
    try {
      rows = await pool.execute("SELECT a.id,a.revision,a.role,a.status,e.email,e.verified_at," +
        "s.seen_at,s.expires_at,s.revision session_revision " +
        "FROM dc24h_sessions s JOIN dc24h_accounts a ON a.id=s.account_id " +
        "JOIN dc24h_emails e ON e.account_id=a.id WHERE s.token=?", [id]) as SessionRow[];
    } catch (error) {
      throw markDefiniteWriteFailure(error);
    }
    const entry = rows[0], at = now();
    if (!entry || entry.role.toString() === "pinger" || entry.status.toString() !== "active" || entry.verified_at === null ||
        entry.revision !== entry.session_revision || at < Number(entry.seen_at) ||
        at >= Number(entry.expires_at)) return null;
    return { token, identity: decode(entry) };
  }
  async function touch(token: string, identity: Identity) {
    return transaction(async db => {
      const idleSeconds = await lockSessionIdleSeconds(db);
      const at = now();
      const updated = await db.execute(
        "UPDATE dc24h_sessions s JOIN dc24h_accounts a ON a.id=s.account_id " +
        "JOIN dc24h_emails e ON e.account_id=a.id SET s.seen_at=?,s.expires_at=? " +
        "WHERE s.token=? AND s.seen_at<=? AND s.expires_at>? AND a.id=? AND s.revision=a.revision " +
        "AND a.revision=? AND a.role=? AND a.role<>'pinger' AND a.status='active' AND e.verified_at IS NOT NULL",
        [at, at + idleSeconds * 1000, digest(token), at, at, identity.id, identity.revision, identity.role],
      ) as { affectedRows: number };
      return updated.affectedRows === 1 ? idleSeconds : null;
    });
  }
  async function revoke(token: string, accountId: string, event: "logout" | "revoke_sessions" | "password_change") {
    await transaction(async db => {
      if (event === "logout") await db.execute("DELETE FROM dc24h_sessions WHERE token=?", [digest(token)]);
      else {
        await db.execute("DELETE FROM dc24h_sessions WHERE account_id=?", [accountId]);
        await db.execute("DELETE FROM dc24h_challenges WHERE account_id=?", [accountId]);
      }
      await audit(db, event, accountId);
    });
  }
  let mailBusy = false;
  async function deliverModerationMail(send: (recipient: string) => Promise<boolean>) {
    if (mailBusy) return;
    mailBusy = true;
    try {
      await pool.execute("UPDATE dc24h_moderation_mail SET state='unknown' " +
        "WHERE state='sending' AND attempted_at<?", [now() - 120_000]);
      const notice = await transaction(async db => {
        const [row] = await db.execute("SELECT q.id,e.email FROM dc24h_moderation_mail q " +
          "JOIN dc24h_moderation_mail_preferences p ON p.account_id=q.account_id AND p.enabled=1 " +
          "JOIN dc24h_accounts a ON a.id=q.account_id AND a.status='active' " +
          "JOIN dc24h_emails e ON e.account_id=q.account_id AND e.verified_at IS NOT NULL " +
          "WHERE q.state='pending' ORDER BY q.id LIMIT 1 FOR UPDATE") as { id: bigint; email: string | Buffer }[];
        if (!row) return null;
        const address = row.email.toString();
        const valid = isSafeMailbox(address);
        await db.execute("UPDATE dc24h_moderation_mail SET state=?,attempted_at=? WHERE id=? AND state='pending'",
          [valid ? "sending" : "skipped",now(),row.id]);
        return valid ? { id:row.id,address } : null;
      });
      if (!notice) return;
      const accepted = await send(notice.address).catch(() => false);
      await pool.execute("UPDATE dc24h_moderation_mail SET state=? WHERE id=? AND state='sending'",
        [accepted ? "sent" : "unknown",notice.id]);
    } finally { mailBusy = false; }
  }
  return {
    csrf, isCsrf, allowed, beginLogin, beginRegistration, beginPasswordReset, passwordResetDelivery,
    delivery, verify, session, touch, revoke, deliverModerationMail,
    async check() {
      const rows = await pool.execute("SELECT COUNT(*) n FROM dc24h_webadmin_schema_migrations") as { n: bigint }[];
      const version = Number(rows[0]?.n);
      // The renamed SQL table names require the complete migration catalog.
      if (version !== stage4Migrations.length) throw Error("Stage IV database is not initialized");
    },
    clean: () => cleanExpired(pool),
    close: () => pool.end(),
  };
}

export type Stage4Store = ReturnType<typeof openStage4Store>;
