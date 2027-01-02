import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { dirname, isAbsolute, join, relative } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as pause } from "node:timers/promises";
import mariadb, { type Connection } from "mariadb";
import { PublicUpstreamError, type PublicBackendTransport } from "../server/public-backend.ts";
import { parseWindowsStage4Response, windowsStage4Transport } from "../server/windows-stage4-transport.ts";
import { parseSnapshot } from "../src/lib/status.ts";
import { parseHubUsers } from "../src/lib/users.ts";
import { quotedBanBatch } from "./fixtures.ts";
import { expectSocketClose, login } from "./windows-hub.ts";

const [executable, directory, adcFixture] = process.argv.slice(2);
const scratch = process.env.RUNNER_TEMP && directory ? relative(realpathSync(process.env.RUNNER_TEMP), realpathSync(directory)) : "";
const disposableRunner = process.env.RUNNER_ENVIRONMENT === "github-hosted" || process.env.DC24H_DISPOSABLE_WINDOWS_FIXTURE === "1";
assert(process.platform === "win32" && disposableRunner &&
  executable && isAbsolute(executable) && adcFixture && isAbsolute(adcFixture) && scratch && !isAbsolute(scratch) && !scratch.startsWith(".."),
"Stage IV qualification requires a disposable Windows runner");

const hub = join(dirname(executable), "dc24h.exe");
const hubToken = join(directory, "api.token");
const config = ["--config", join(directory, "stage4.ini"), "--stage4-serving", "--stop-on-stdin",
  "--live-token", join(directory, "stage4-live.token")];
const hubConfig = ["--config", join(directory, "stage4-live.json"), "--stop-on-stdin"];
const hubReady = /^dc24h\.eu [\w.+-]+ ready$/;
const tokenFile = join(directory, "stage4.token");
const plain = "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n";

function nativeRequest(wire: string, token = tokenFile) {
  return spawnSync(executable, ["--request", token], { input: wire, timeout: 5000, windowsHide: true });
}

function readHubSnapshot() {
  return parseSnapshot(JSON.parse(execFileSync(hub, ["--status", hubToken], { encoding: "utf8", timeout: 5000 })));
}

async function withReadyNative(program: string, args: string[], ready: RegExp, run: () => Promise<void>) {
  const service = spawn(program, args, { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
  const diagnosticLimit = 4096;
  let diagnostics = "";
  service.stderr.setEncoding("utf8").on("data", (chunk: string) => {
    diagnostics += chunk.slice(0, diagnosticLimit - diagnostics.length);
  });
  const closed = once(service, "close");
  const lines = createInterface({ input: service.stdout });
  const limit = new AbortController();
  let exercised = false;
  try {
    const startup = await Promise.race([
      once(lines, "line").then(([line]) => line),
      closed.then(([code, signal]) => {
        const detail = diagnostics.trim();
        throw Error(`Native Stage IV fixture exited during startup (${signal ?? code})${detail ? `\n${detail}` : ""}`);
      }),
      pause(10000, "", { signal: limit.signal }),
    ]);
    assert.match(startup as string, ready);
    await run();
    exercised = true;
  } finally {
    limit.abort();
    lines.close();
    service.stdin.end();
    const timeout = setTimeout(() => service.kill(), 6000);
    try {
      const exit = await closed;
      if (exercised) assert.deepEqual(exit, [0, null], diagnostics.trim() || "Native Stage IV fixture did not stop cleanly");
    }
    finally { clearTimeout(timeout); }
  }
}

async function exerciseLive(backend: PublicBackendTransport, session: string, registeredSession: string, db: Connection, accountId: string) {
  const post = (path: Parameters<PublicBackendTransport>[0], fields: Record<string, string>, digest = session) =>
    backend(path, "POST", new URLSearchParams({ ...fields, session_digest: digest }).toString());
  const forbidden = (error: unknown) => error instanceof PublicUpstreamError && error.status === 403;
  await assert.rejects(post("/api/v1/stage4/hublist/status", {}, registeredSession), forbidden);
  await assert.rejects(post("/api/v1/stage4/hub/name", { name: "Unauthorised" }, registeredSession), forbidden);
  const messages = "/api/v1/stage4/hub/messages";
  const listMessages = { operation: "hub.messages.list" };
  await assert.rejects(post(messages, listMessages, registeredSession), forbidden);
  const initialMessages = await post(messages, listMessages) as { revision: string; rules: unknown[] };
  assert.deepEqual(initialMessages.rules, []);
  const addMessage = { operation: "hub.messages.add", expected: initialMessages.revision, command: "+rules",
    definition: "Witaj %[NICK]\nRegulamin", description: "", sender: "", flags: "50", interval_seconds: "0",
    minimum: "guest", maximum: "owner" };
  const savedMessages = await post(messages, addMessage) as { revision: string; rules: { command: string; definition: string }[] };
  assert.equal(savedMessages.rules[0]?.definition, addMessage.definition);
  await assert.rejects(post(messages, addMessage), error => error instanceof PublicUpstreamError && error.status === 409);
  await post(messages, { operation: "hub.messages.delete", expected: savedMessages.revision, command: "+rules" });
  const welcome = "/api/v1/stage4/hub/welcome";
  const getGuest = { operation: "hub.welcome.get", role: "guest" };
  await assert.rejects(post(welcome, getGuest, registeredSession), forbidden);
  assert.deepEqual(await post(welcome, getGuest), { role: "guest", message: null, editable: true });
  const setGuest = { operation: "hub.welcome.set", role: "guest", message: "Witaj gościu!", expected: "" };
  assert.deepEqual(await post(welcome, setGuest), { role: "guest", message: setGuest.message, editable: true });
  await assert.rejects(post(welcome, { ...setGuest, message: "Stale welcome" }),
    error => error instanceof PublicUpstreamError && error.status === 409);
  const profilePath = join(directory, "stage4-live", "profile.txt");
  const storedProfile = readFileSync(profilePath);
  const manualProfile = storedProfile.toString("utf8").replace(/^topic=$/m, "topic=Manual topic");
  assert.notEqual(manualProfile, storedProfile.toString("utf8"));
  writeFileSync(profilePath, manualProfile);
  await assert.rejects(post(welcome, { ...setGuest, expected: setGuest.message, message: "Pending welcome" }),
    error => error instanceof PublicUpstreamError && error.status === 409);
  assert.equal(readFileSync(profilePath, "utf8"), manualProfile);
  writeFileSync(profilePath, storedProfile);
  assert.deepEqual(await post(welcome, { ...getGuest, role: "administrator" }),
    { role: "administrator", message: null, editable: true });
  const name = await post("/api/v1/stage4/hub/name", { name: "Windows Live Hub" });
  assert.deepEqual(name, { name: "Windows Live Hub", editable: true });
  const profile = await post("/api/v1/stage4/hub/profile", {
    name: "Windows Live Hub", description: "Approved by Stage IV", topic: "Live topic",
    bot_nickname: "Stage4Bot", bot_description: "Native fixture", send_user_info: "1",
  }) as { topic: string; bot_nickname: string; editable: boolean };
  assert.equal(profile.topic, "Live topic");
  assert.equal(profile.bot_nickname, "Stage4Bot");
  assert.equal(profile.editable, true);
  const share = await post("/api/v1/stage4/hub/share-limits", { scope: "global", min_share: "0", max_share: "1099511627776" });
  const users = await post("/api/v1/stage4/hub/user-limits", { scope: "global", max_users: "50" });
  assert(share && users);
  const limit = await post("/api/v1/stage4/hublist/limit", { max_entries: "2" }) as { max_entries: number };
  assert.equal(limit.max_entries, 2);
  await post("/api/v1/stage4/hublist/entry", { action: "add", slot: "1", field: "entry", value: "" });
  const hublist = await post("/api/v1/stage4/hublist/status", {}) as { editable: boolean; entries: unknown[] };
  assert(hublist.editable && hublist.entries[0] !== null);
  assert.match(readFileSync(join(directory, "stage4-live", "hublist.ini"), "utf8"), /^max_entries\s*=\s*2$/m);
  let snapshot = readHubSnapshot();
  for (let attempt = 0; snapshot.server.hub_topic !== "Live topic" && attempt < 20; attempt++) {
    await pause(100);
    snapshot = readHubSnapshot();
  }
  assert.equal(snapshot.server.hub_name, "Windows Live Hub");
  assert.equal(snapshot.server.hub_topic, "Live topic");
  assert.equal(snapshot.server.hub_profile_editable, true);
  assert.equal(snapshot.server.hub_role_welcome_editable, true);

  const client = await login("127.0.0.1", 16123, null, 1, undefined, "IMSG Witaj\\sgościu!");
  try {
    const getUsers = () => parseHubUsers(JSON.parse(execFileSync(hub, ["--users", hubToken], { encoding: "utf8", timeout: 5000 })));
    let online = getUsers();
    for (let attempt = 0; !online.users.length && attempt < 20; attempt++) {
      await pause(100);
      online = getUsers();
    }
    assert(online.moderation_instance && online.users[0]?.sid === client.sid);
    const target = online.users[0].session;
    await assert.rejects(post("/api/v1/stage4/hub/kick", {
      instance: "00".repeat(16), target_session: target, reason: "stale hub fixture", confirm: "KICK",
    }), error => error instanceof PublicUpstreamError && error.status === 409);
    const closed = expectSocketClose(client.socket);
    const [kick] = await Promise.all([post("/api/v1/stage4/hub/kick", {
      instance: online.moderation_instance, target_session: target, reason: "native Stage IV fixture", confirm: "KICK",
    }), closed]);
    assert.deepEqual(kick, { kicked: true });
    const [{ outcome }] = await db.execute("SELECT outcome FROM dc24h_live_kick_audit WHERE actor_id=? AND target_id=? ORDER BY id DESC LIMIT 1",
      [accountId, target]) as { outcome: Buffer | string }[];
    assert.equal(String(outcome), "succeeded");
  } finally { client.socket.destroy(); }
  await exerciseAdcOwner(db, accountId);
  const language = await post("/api/v1/stage4/hub/language", { operation: "hub.language.set", code: "pl" }) as
    { code: string; available: string[] };
  assert.equal(language.code, "pl");
  assert(language.available.includes("us"));
  assert.match(readFileSync(join(directory, "stage4-live", "profile.txt"), "utf8"), /^language=pl$/m);
}

async function exerciseAdcOwner(db: Connection, accountId: string) {
  const adcPassword = readFileSync(join(directory, "owner.adc-password"), "utf8").trim();
  const leaf = readFileSync(join(directory, "server.pem"));
  const client = await login("127.0.0.1", 16124, leaf, 0, { nickname: "WinOwner", respond: nonce =>
    execFileSync(adcFixture, ["--fixture-response", nonce], { input: adcPassword + "\n", encoding: "utf8", timeout: 5000 }).trim() });
  try {
    assert.match(await client.until("DMSG "), /Your\\sconnection\\sdetails:/);
    const command = async (text: string) => {
      client.socket.setTimeout(8000, () => client.socket.destroy());
      client.socket.write(`BMSG ${client.sid} ${text.replaceAll(" ", "\\s")}\n`);
      return client.until("DMSG ");
    };
    assert.match(await command("!sysinfo"), /System:\\sWindows/);
    assert.match(await command("!hublist list"), /max_entries=2/);
    assert.match(await command("!webadmin get hub.name"), /hub\.name=Windows\\sLive\\sHub/);
    assert.match(await command("!webadmin set webadmin.session_idle_timeout 720"), /Saved\\swebadmin\.session_idle_timeout/);
    const [{ session_idle_seconds }] = await db.execute("SELECT session_idle_seconds FROM dc24h_webadmin_settings WHERE id=1") as
      { session_idle_seconds: number }[];
    assert.equal(Number(session_idle_seconds), 720);

    const profilePath = join(directory, "stage4-live", "profile.txt");
    writeFileSync(profilePath, readFileSync(profilePath, "utf8").replace(/^topic=Live topic$/m, "topic=Reloaded topic"));
    const protocolPath = join(directory, "stage4-live.ini");
    const protocol = readFileSync(protocolPath, "utf8");
    const shorterIdle = protocol.replace(/^(\[network\]\r?\n)/m, "$1idle_timeout = 2\n");
    assert.notEqual(shorterIdle, protocol);
    const idle = connect(16123, "127.0.0.1");
    const keepalive = setInterval(() => client.socket.write("\n"), 300);
    try {
      await once(idle, "connect");
      idle.resume();
      await pause(2300);
      assert.equal(idle.destroyed, false);
      const expired = expectSocketClose(idle).catch(error => {
        throw new Error("Idle ADC connection survived the reloaded timeout", { cause: error });
      });
      writeFileSync(protocolPath, shorterIdle);
      const [reloaded] = await Promise.all([command("!reload"), expired]);
      assert.match(reloaded, /Hub\\sconfiguration\\sreloaded/);
    } finally {
      clearInterval(keepalive);
      writeFileSync(protocolPath, protocol);
      idle.destroy();
    }
    assert.match(await command("!reload"), /Hub\\sconfiguration\\sreloaded/);
    const closed = expectSocketClose(client.socket);
    const [restart] = await Promise.all([command("!restart"), closed]);
    assert.match(restart, /Hub\\srestarting/);
    for (let attempt = 0; attempt < 30; attempt++) {
      const outcomes = await db.execute("SELECT outcome FROM dc24h_audit_events WHERE action='hub.restart' AND actor_id=? ORDER BY id DESC LIMIT 1", [accountId]) as
        { outcome: Buffer | string }[];
      if (outcomes.some(({ outcome }) => String(outcome) === "succeeded")) {
        const snapshot = readHubSnapshot();
        assert.equal(snapshot.server.hub_topic, "Reloaded topic");
        return;
      }
      await pause(200);
    }
    throw Error("Native ADC Owner restart did not complete its audit");
  } finally { client.socket.destroy(); }
}

async function exercise(password: string, revision: string, accountId: string, db: Connection) {
  await withReadyNative(executable, config, /^dc24h-account-admin [\w.+-]+ ready$/, async () => {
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

    const backend = windowsStage4Transport({ executable, tokenFile, liveHubControl: true });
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
    const preview = await action("bans.batch.preview", { entries: JSON.stringify(quotedBanBatch) }) as
      { rows: { state: string }[] };
    assert.deepEqual(preview.rows.map(row => row.state), Array(5).fill("ready"));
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
    await exerciseLive(backend, session, registeredSession, db, accountId);
    await assert.rejects(action("accounts.disable", { id, revision: createdRevision }),
      error => error instanceof PublicUpstreamError && error.status === 409);
    const [{ audit_cursor }] = await db.execute("SELECT COALESCE(MAX(id),0) AS audit_cursor FROM dc24h_audit_events") as
      { audit_cursor: bigint }[];
    const disabled = await action("accounts.disable", { id, revision: active.account.revision }) as { account: { status: string } };
    assert.equal(disabled.account.status, "disabled");
    const audit = await action("audit.list", { after: String(audit_cursor) }) as
      { events: { action: string; actor_id: string; target_id: string; outcome: string }[] };
    assert(audit.events.some(event => event.action === "accounts.disable" && event.actor_id === accountId &&
      event.target_id === id && event.outcome === "succeeded"));
    const recorded = await db.execute(
      "SELECT id FROM dc24h_audit_events WHERE id>? AND action='accounts.disable' AND actor_id=? AND target_kind='account' AND target_id=? AND outcome='succeeded'",
      [audit_cursor, accountId, id]) as unknown[];
    assert.equal(recorded.length, 1);

    await db.execute("DELETE FROM dc24h_sessions WHERE token=UNHEX(?)", [session]);
    await assert.rejects(action("accounts.list", { after: "0" }), error => error instanceof PublicUpstreamError && error.status === 401);
  });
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
    gateway: { user: "dc24h_stage4_production", password: readFileSync(join(directory, "stage4-gateway.password"), "utf8").trim() } }));
  try {
    const bootstrap = join(dirname(executable), "../webadmin/windows-stage4-database.mjs");
    for (let attempt = 0; attempt < 2; attempt++) {
      const result = execFileSync(process.execPath, [bootstrap], { input: provisioning, encoding: "utf8", timeout: 30_000 });
      assert.deepEqual(JSON.parse(result), { database: "dc24h", native_schema: 15, webadmin_schema: 11, sql_grants: "PASS" });
    }
  } finally {
    provisioning.fill(0);
  }
  await db.execute("INSERT INTO dc24h_emails (account_id,email,verified_at) VALUES (?,?,?)",
    [owner.id, "windows-owner@example.invalid", Date.now()]);
  await withReadyNative(hub, hubConfig, hubReady, () => exercise(ownerPassword, String(owner.revision), String(owner.id), db));
  await withReadyNative(hub, hubConfig, hubReady, async () => {
    assert.equal(readHubSnapshot().server.hub_topic, "Reloaded topic");
  });
} finally {
  await db.end();
}
