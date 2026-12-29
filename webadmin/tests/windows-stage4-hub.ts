import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { readFileSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, relative } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as pause } from "node:timers/promises";
import mariadb, { type Connection } from "mariadb";
import { PublicUpstreamError } from "../server/public-backend.ts";
import { parseWindowsStage4Response, windowsStage4Transport } from "../server/windows-stage4-transport.ts";

const [executable, directory] = process.argv.slice(2);
const scratch = process.env.RUNNER_TEMP && directory ? relative(realpathSync(process.env.RUNNER_TEMP), realpathSync(directory)) : "";
assert(process.platform === "win32" && process.env.RUNNER_ENVIRONMENT === "github-hosted" &&
  executable && isAbsolute(executable) && scratch && !isAbsolute(scratch) && !scratch.startsWith(".."),
"Stage IV qualification requires a disposable Windows hosted runner");

const config = ["--config", join(directory, "stage4.ini"), "--stage4-serving", "--stop-on-stdin"];
const tokenFile = join(directory, "stage4.token");
const plain = "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n";

function nativeRequest(wire: string, token = tokenFile) {
  return spawnSync(executable, ["--request", token], { input: wire, timeout: 5000, windowsHide: true });
}

async function exercise(password: string, revision: string, accountId: string, db: Connection) {
  const service = spawn(executable, config, { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
  const closed = once(service, "close");
  const lines = createInterface({ input: service.stdout });
  const limit = new AbortController();
  try {
    const startup = await Promise.race([
      once(lines, "line").then(([line]) => line),
      closed.then(() => { throw Error("Native account service exited during startup"); }),
      pause(10000, "", { signal: limit.signal }),
    ]);
    assert.match(startup as string, /^dc24h-account-admin [\w.+-]+ ready$/);
    const normal = nativeRequest(plain);
    assert.equal(normal.status, 0);
    assert.deepEqual(parseWindowsStage4Response(normal.stdout), { status: "ok", source: "stage4-account-service" });

    for (const token of ["wrong.token", "broad.token", "linked.token", "redirect.token"]) {
      const rejected = nativeRequest(plain, join(directory, token));
      assert.equal(rejected.status, 1);
      assert.equal(rejected.stdout.length, 0);
    }
    const invalid = nativeRequest(plain + plain);
    assert.equal(invalid.status, 0);
    assert.throws(() => parseWindowsStage4Response(invalid.stdout),
      error => error instanceof PublicUpstreamError && error.status === 400);
    assert.equal(nativeRequest("a".repeat(8193)).status, 1);

    const backend = windowsStage4Transport({ executable, tokenFile });
    const form = (path: "/api/v1/admin/access" | "/api/v1/stage4/admin", fields: Record<string, string>) =>
      backend(path, "POST", new URLSearchParams(fields).toString());
    const proof = (value: string) => form("/api/v1/admin/access", { action: "prove", account_name: "WinOwner", proof: value });
    const summary = await backend("/api/v1/stage4/identity-summary", "GET") as { accounts: { owners: number }; verified_emails: number };
    assert.equal(summary.accounts.owners, 1);
    assert.equal(summary.verified_emails, 1);
    assert.deepEqual((await proof(password) as { account: { id: string } }).account.id, accountId);
    await assert.rejects(proof(randomBytes(32).toString("hex")),
      error => error instanceof PublicUpstreamError && error.status === 403);

    const session = randomBytes(32).toString("hex");
    const action = (operation: string, fields: Record<string, string> = {}) =>
      form("/api/v1/stage4/admin", { operation, session_digest: session, ...fields });
    await assert.rejects(action("session.idle.get"), error => error instanceof PublicUpstreamError && error.status === 401);
    await assert.rejects(action("maxminddb.status"), error => error instanceof PublicUpstreamError && error.status === 401);
    const now = Date.now();
    await db.execute("INSERT INTO dc24h_sessions VALUES (UNHEX(?),?,?,?,?,?)",
      [session, accountId, revision, now, now, now + 60_000]);

    assert.deepEqual(await action("session.idle.set", { seconds: "900" }), { seconds: 900 });
    assert.deepEqual(await action("maxminddb.status"), { authorized: true });
    await assert.rejects(action("maxminddb.install"), error => error instanceof PublicUpstreamError && error.status === 404);
    const created = await action("accounts.create", { name: "WinStage4Account", password: randomBytes(32).toString("hex") }) as
      { account: { id: string; revision: string; name: string } };
    assert.equal(created.account.name, "WinStage4Account");
    const { id, revision: createdRevision } = created.account;
    const active = await action("accounts.activate", { id, revision: createdRevision }) as { account: { revision: string; status: string } };
    assert.equal(active.account.status, "active");
    await db.execute("INSERT INTO dc24h_emails (account_id,email,verified_at) VALUES (?,?,?)",
      [id, "windows-registered@example.invalid", now]);
    const registeredSession = randomBytes(32).toString("hex");
    await db.execute("INSERT INTO dc24h_sessions VALUES (UNHEX(?),?,?,?,?,?)",
      [registeredSession, id, active.account.revision, now, now, now + 60_000]);
    await assert.rejects(action("accounts.list", { after: "0", session_digest: registeredSession }),
      error => error instanceof PublicUpstreamError && error.status === 403);
    await assert.rejects(action("accounts.disable", { id, revision: createdRevision }),
      error => error instanceof PublicUpstreamError && error.status === 409);
    const disabled = await action("accounts.disable", { id, revision: active.account.revision }) as { account: { status: string } };
    assert.equal(disabled.account.status, "disabled");
    const audit = await action("audit.list", { after: "0" }) as { events: { action: string; target_id: string }[] };
    assert(audit.events.some(event => event.action === "accounts.disable" && event.target_id === id));

    await db.execute("DELETE FROM dc24h_sessions WHERE token=UNHEX(?)", [session]);
    await assert.rejects(action("accounts.list", { after: "0" }), error => error instanceof PublicUpstreamError && error.status === 401);
  } finally {
    limit.abort();
    lines.close();
    service.stdin.end();
    const timeout = setTimeout(() => service.kill(), 6000);
    try { assert.deepEqual(await closed, [0, null]); }
    finally { clearTimeout(timeout); }
  }
}

const privateConfig = join(directory, "stage4-runtime.json");
assert.deepEqual(execFileSync(executable, ["--read-gateway-config", privateConfig], { timeout: 5000 }), readFileSync(privateConfig));
assert.equal(spawnSync(executable, ["--read-gateway-config", join(directory, "broad.token")], { timeout: 5000 }).status, 1);
const password = readFileSync(join(directory, "db.password"), "utf8").trim();
const ownerPassword = readFileSync(join(directory, "owner.password"), "utf8").trim();
const db = await mariadb.createConnection({ host: "127.0.0.1", port: 16119, database: "dc24h", user: "dc24h", password });
try {
  const [owner] = await db.execute("SELECT id,revision FROM dc24h_accounts WHERE name='WinOwner' AND role='owner' AND status='active'") as
    { id: bigint; revision: bigint }[];
  const preserved = await db.execute("SELECT id FROM dc24h_accounts WHERE name='upgrade-preservation'") as unknown[];
  assert(owner && preserved.length === 1, "Expected disposable Owner and upgrade fixtures");
  const premature = spawnSync(executable, ["--config", join(directory, "stage4-uninitialized.ini"), "--stage4-serving"],
    { timeout: 15000, windowsHide: true, stdio: "ignore" });
  assert.equal(premature.status, 1, "Account service accepted an absent WebAdmin schema");

  const provisioning = Buffer.from(JSON.stringify({ database: "dc24h", port: 16119, admin: { user: "root", password },
    authority: { user: "dc24h_stage4_auth", password: readFileSync(join(directory, "stage4-db.password"), "utf8").trim() },
    gateway: { user: "dc24h_stage4_production", password: randomBytes(32).toString("hex") } }));
  try {
    const bootstrap = join(dirname(executable), "../webadmin/windows-stage4-database.mjs");
    for (let attempt = 0; attempt < 2; attempt++) {
      const result = execFileSync(process.execPath, [bootstrap], { input: provisioning, encoding: "utf8", timeout: 30_000 });
      assert.deepEqual(JSON.parse(result), { database: "dc24h", native_schema: 14, webadmin_schema: 11, sql_grants: "PASS" });
    }
  } finally {
    provisioning.fill(0);
  }
  await db.execute("INSERT INTO dc24h_emails (account_id,email,verified_at) VALUES (?,?,?)",
    [owner.id, "windows-owner@example.invalid", Date.now()]);
  await exercise(ownerPassword, String(owner.revision), String(owner.id), db);
} finally {
  await db.end();
}
