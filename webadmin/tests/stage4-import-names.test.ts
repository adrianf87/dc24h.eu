import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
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

test("Stage IV import keeps byte-distinct account names", async () => {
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
        identities: [],
        bans: [],
      });
      const names = (await db.query("SELECT HEX(name) AS name FROM dc24h_accounts ORDER BY id") as { name: string }[])
        .map(row => row.name);
      const credentials = await db.query("SELECT COUNT(*) AS n FROM dc24h_account_credentials") as { n: number | bigint }[];
      const emails = await db.query("SELECT HEX(email) AS email FROM dc24h_emails") as { email: string }[];
      assert.equal(result.imported_accounts, 2);
      assert.equal(result.skipped_accounts, 0);
      assert.deepEqual(names, ["4F776E6572", "416C696365", "616C696365"]);
      assert.equal(Number(credentials[0].n), 2);
      assert.equal(result.imported_credentials, 2);
      assert.equal(result.imported_emails, 1);
      assert.deepEqual(emails.map(row => row.email), ["616C696365406578616D706C652E74657374"]);
    } finally {
      await db.end();
    }
  } finally {
    mariadbd.kill("SIGTERM");
    await new Promise(resolve => mariadbd.once("exit", resolve));
    rmSync(directory, { recursive: true, force: true });
  }
});
