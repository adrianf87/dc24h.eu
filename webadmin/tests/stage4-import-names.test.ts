import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import mariadb from "mariadb";
import { importExportedUsers } from "../server/stage4-db-migration.ts";

const installDb = process.env.MARIADB_INSTALL_DB ?? "mariadb-install-db";
const server = process.env.MARIADBD ?? "mariadbd";

async function waitForSocket(socket: string) {
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    try {
      const db = await mariadb.createConnection({ socketPath: socket, user: "root" });
      await db.end();
      return;
    } catch {
      await new Promise(resolve => setTimeout(resolve, 100));
    }
  }
  throw new Error("disposable MariaDB did not become ready");
}

test("Stage IV import keeps byte-distinct names and exact 64-bit account references", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dc24h-import-names-"));
  const data = join(directory, "data");
  const socket = join(directory, "db.sock");
  const installed = spawnSync(installDb, ["--no-defaults", `--datadir=${data}`, "--auth-root-authentication-method=normal"], {
    encoding: "utf8",
  });
  assert.equal(installed.status, 0, installed.stderr || installed.stdout);
  const mariadbd = spawn(server, [
    "--no-defaults", `--datadir=${data}`, `--socket=${socket}`, `--pid-file=${join(directory, "db.pid")}`,
    "--skip-networking", "--skip-grant-tables",
  ], { stdio: "ignore" });
  const stopped = once(mariadbd, "close");
  try {
    await waitForSocket(socket);
    const db = await mariadb.createConnection({ socketPath: socket, user: "root" });
    try {
      await db.query("CREATE DATABASE import_names");
      await db.query("USE import_names");
      await db.query(`CREATE TABLE dc24h_accounts (
        id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
        name VARBINARY(64) NOT NULL,
        role VARBINARY(16) NOT NULL,
        status VARBINARY(16) NOT NULL,
        created_at BIGINT NOT NULL,
        updated_at BIGINT NOT NULL,
        last_login_at BIGINT NULL,
        revision BIGINT NOT NULL,
        UNIQUE KEY dc24h_accounts_name (name)
      )`);
      await db.query("CREATE TABLE dc24h_emails (account_id BIGINT PRIMARY KEY, email VARCHAR(254) NOT NULL, initial_owner TINYINT NULL, verified_at BIGINT NULL)");
      await db.query("CREATE TABLE dc24h_account_identities (account_id BIGINT PRIMARY KEY, nickname VARBINARY(64) NOT NULL, cid VARBINARY(39) NOT NULL, created_at BIGINT NOT NULL)");
      await db.query("CREATE TABLE dc24h_account_credentials (account_id BIGINT PRIMARY KEY, verifier VARBINARY(192) NOT NULL, created_at BIGINT NOT NULL)");
      await db.query(`CREATE TABLE dc24h_bans (
        id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, kind VARBINARY(16), subject VARBINARY(64), reason VARBINARY(256),
        created_at BIGINT, expires_at BIGINT NULL, created_by BIGINT, revoked_at BIGINT NULL, revoked_by BIGINT NULL, revision BIGINT
      )`);
      await db.query("ALTER TABLE dc24h_accounts AUTO_INCREMENT=9007199254740993");
      await db.query("INSERT INTO dc24h_accounts(name,role,status,created_at,updated_at,revision) VALUES ('Owner','owner','active',1,1,1)");
      const verifier = Buffer.alloc(161, 0x61).toString("base64");
      const result = await importExportedUsers(db, "import_names", {
        accounts: [
          { old_id: "2", name: "Alice", role: "registered", status: "disabled", created_at: 1, updated_at: 1, last_login_at: null, revision: 1 },
          { old_id: "3", name: "alice", role: "registered", status: "disabled", created_at: 1, updated_at: 1, last_login_at: null, revision: 1 },
        ],
        credentials: [
          { old_account_id: "2", verifier_base64: verifier, created_at: 1 },
          { old_account_id: "3", verifier_base64: verifier, created_at: 1 },
        ],
        emails: [{ old_account_id: "3", email: "alice@example.test", verified_at: 1 }],
        identities: [{ old_account_id: "3", nickname: "alice", cid: "A".repeat(39), created_at: 1 }],
        bans: [{ kind: "account", subject: "3", reason: "Imported ban", created_at: 1, expires_at: null,
          old_created_by: "1", revoked_at: null, old_revoked_by: null, revision: 1 }],
      });
      const names = (await db.query("SELECT HEX(name) AS name FROM dc24h_accounts ORDER BY id") as { name: string }[])
        .map(row => row.name);
      const credentials = await db.query("SELECT account_id FROM dc24h_account_credentials ORDER BY account_id") as { account_id: bigint }[];
      const emails = await db.query("SELECT account_id, email FROM dc24h_emails") as { account_id: bigint; email: string }[];
      const identities = await db.query("SELECT account_id FROM dc24h_account_identities") as { account_id: bigint }[];
      const bans = await db.query("SELECT subject, created_by FROM dc24h_bans") as { subject: Buffer; created_by: bigint }[];
      assert.equal(result.imported_accounts, 2);
      assert.equal(result.skipped_accounts, 0);
      assert.deepEqual(names, ["4F776E6572", "416C696365", "616C696365"]);
      assert.deepEqual(credentials.map(row => row.account_id), [9007199254740994n, 9007199254740995n]);
      assert.equal(result.imported_credentials, 2);
      assert.equal(result.imported_emails, 1);
      assert.deepEqual(emails.map(row => [row.account_id, row.email]), [[9007199254740995n, "alice@example.test"]]);
      assert.deepEqual(identities.map(row => row.account_id), [9007199254740995n]);
      assert.deepEqual(bans.map(row => [row.subject.toString(), row.created_by]), [["9007199254740995", 9007199254740993n]]);
    } finally {
      await db.end();
    }
  } finally {
    mariadbd.kill("SIGTERM");
    await stopped;
    rmSync(directory, { recursive: true, force: true });
  }
});
