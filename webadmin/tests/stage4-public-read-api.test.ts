import assert from "node:assert/strict";
import { createServer, request } from "node:http";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { databasePublicGateway } from "../server/public-gateway.ts";
import { readAdminInput } from "../server/public-admin.ts";
import { parseHublistSettings } from "../src/lib/hublist.ts";
import { MAXMINDDB_EDITIONS } from "../src/lib/maxminddb.ts";
import { publicBackend } from "../server/public-backend.ts";
import type { PublicBackend } from "../server/public-backend.ts";
import { stage4SessionDigest } from "../server/stage4-store.ts";
import type { Stage4Store } from "../server/stage4-store.ts";
import { quotedBanBatch, snapshot } from "./fixtures.ts";

const sessionToken = "a".repeat(64);
const host = "127.0.0.1:4278";
const origin = "https://stage4.example.test";
const csrf = "b".repeat(64);
const user = { token: sessionToken, issued: Date.now(),
  identity: { id: "7", role: "owner", status: "active", revision: "1" } };

test("Stage IV accepts five full-length escaped ban reasons in one preview", async () => {
  const entries = JSON.stringify(quotedBanBatch);
  const body = JSON.stringify({ operation: "bans.batch.preview", entries });
  assert.ok(Buffer.byteLength(body) > 4096);
  const db = {
    session: async (token: string) => token === sessionToken ? user : null,
    isCsrf: (_scope: string, _token: string, supplied: string) => supplied === csrf,
    allowed: async () => true,
    touch: async () => 1800,
  } as unknown as Stage4Store;
  const rows = quotedBanBatch.map(entry => ({ ...entry, state: "ready" }));
  const backend = {
    async adminOperation(operation: string, values: Record<string, string>, digest: string) {
      assert.equal(operation, "bans.batch.preview");
      assert.equal(values.entries, entries);
      assert.equal(digest, stage4SessionDigest(sessionToken));
      return { rows, active: "0", capacity: 4096 };
    },
  } as unknown as PublicBackend;
  const server = createServer(databasePublicGateway({
    db, backend, origin, sendCode: async () => false, sendResetLink: async () => false,
  }));
  try {
    await once(server.listen(0, "127.0.0.1"), "listening");
    const address = server.address();
    assert(address && typeof address !== "string");
    const result = await new Promise<{ status?: number; data: unknown }>((resolve, reject) => {
      const req = request({ hostname: "127.0.0.1", port: address.port, path: "/stage4/v1/admin", method: "POST",
        headers: { Host: host, Origin: origin, "X-DC24H-Stage4-IP": "192.0.2.10",
          Cookie: "__Host-dc24h_stage4_session=" + sessionToken, "X-DC24H-Stage4-Csrf": csrf,
          "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) },
      }, res => {
        const chunks: Buffer[] = [];
        res.on("data", chunk => chunks.push(chunk as Buffer));
        res.on("error", reject);
        res.on("end", () => resolve({ status: res.statusCode, data: JSON.parse(Buffer.concat(chunks).toString()) }));
      });
      req.on("error", reject);
      req.end(body);
    });
    assert.deepEqual(result, { status: 200, data: { schema: 1, data: { rows, active: "0", capacity: 4096 } } });
  } finally { await new Promise<void>(resolve => server.close(() => resolve())); }
});

test("Stage IV protects MaxMindDB uploads and automatic-update settings with the active Owner session", async () => {
  const directory = await mkdtemp(join(tmpdir(), "dc24h-maxminddb-"));
  const socket = join(directory, "bridge.sock");
  const actor = { ...user, identity: { ...user.identity } };
  let touched = 0;
  const db = {
    session: async (token: string) => token === sessionToken ? actor : null,
    allowed: async () => true,
    touch: async () => { touched++; return 1800; },
    isCsrf: (scope: string, token: string, value: string) => scope === "session" && token === sessionToken && value === csrf,
  } as unknown as Stage4Store;
  const calls: { path?: string; digest: unknown; body: Buffer }[] = [];
  const databases = MAXMINDDB_EDITIONS.map(edition => ({ edition, build_epoch: 1796342400, size: 8192 }));
  const command = { action: "save", account_id: "42", license_key: "Fixture_Only_mmk" };
  const automatic = { state: "queued", last_checked_at: null, next_check_at: 1796342401, result: null };
  const bridge = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    calls.push({ path: req.url, digest: req.headers["x-dc24h-stage4-session-digest"], body: Buffer.concat(chunks) });
    res.writeHead(200, { "Content-Type": "application/json" });
    if (req.url?.endsWith("/automatic")) {
      res.end(JSON.stringify({ databases, automatic: { ...automatic, license_key: command.license_key } }));
      return;
    }
    res.end(JSON.stringify({ databases: req.method === "POST" ? databases : [] }));
  });
  const server = createServer(databasePublicGateway({
    db, backend: publicBackend({ socket, token: "" }), origin, sendCode: async () => false,
    sendResetLink: async () => false,
  }));
  try {
    await Promise.all([once(bridge.listen(socket), "listening"), once(server.listen(0, "127.0.0.1"), "listening")]);
    const address = server.address();
    assert(address && typeof address !== "string");
    const payload = Buffer.alloc(65536, 0x5a);
    const query = (headers: Record<string, string>, body?: Buffer, endpoint = "maxminddb") => new Promise<{
      status?: number; data: unknown;
    }>((resolve, reject) => {
      const req = request({ hostname: "127.0.0.1", port: address.port, path: "/stage4/v1/" + endpoint,
        method: body ? "POST" : "GET",
        headers: { Host: host, Origin: origin, "X-DC24H-Stage4-IP": "192.0.2.10",
          ...(body ? { "Content-Type": "application/octet-stream", "Content-Length": body.length } : {}), ...headers },
      }, res => {
        const chunks: Buffer[] = [];
        res.on("data", chunk => chunks.push(chunk as Buffer));
        res.on("error", reject);
        res.on("end", () => resolve({ status: res.statusCode, data: JSON.parse(Buffer.concat(chunks).toString()) }));
      });
      req.on("error", reject);
      req.end(body);
    });
    const cookie = { Cookie: "__Host-dc24h_stage4_session=" + sessionToken };
    const authorized = { ...cookie, "X-DC24H-Stage4-Csrf": csrf };
    const configure = (headers: Record<string, string>, data = command) =>
      query({ ...headers, "Content-Type": "application/json" }, Buffer.from(JSON.stringify(data)), "maxminddb/automatic");
    assert.equal((await query({})).status, 401);
    assert.equal((await query(cookie, payload)).status, 403);
    assert.equal((await query({ ...authorized, Origin: "https://foreign.example.test" }, payload)).status, 403);
    actor.identity.role = "administrator";
    assert.equal((await query(authorized, payload)).status, 403);
    assert.equal((await configure(authorized)).status, 403);
    assert.equal(calls.length, 0);
    assert.deepEqual(await query(cookie), { status: 200, data: { schema: 1, data: { databases: [] } } });
    assert.equal(touched, 1);
    const background = { "X-DC24H-Background-Refresh": "1" };
    assert.equal((await query(background)).status, 401);
    assert.deepEqual(await query({ ...cookie, ...background }), { status: 200, data: { schema: 1, data: { databases: [] } } });
    assert.equal(touched, 1);
    actor.identity.role = "owner";
    assert.equal((await configure(cookie)).status, 403);
    assert.equal((await configure(authorized, { ...command, license_key: "invalid key" })).status, 400);
    assert.deepEqual(await query(authorized, payload), { status: 200, data: { schema: 1, data: { databases } } });
    assert.deepEqual(await configure({ ...authorized, ...background }),
      { status: 200, data: { schema: 1, data: { databases, automatic } } });
    assert.equal(touched, 3);
    assert.deepEqual(calls, [
      { path: "/api/v1/stage4/hub/maxminddb", digest: stage4SessionDigest(sessionToken), body: Buffer.alloc(0) },
      { path: "/api/v1/stage4/hub/maxminddb", digest: stage4SessionDigest(sessionToken), body: Buffer.alloc(0) },
      { path: "/api/v1/stage4/hub/maxminddb", digest: stage4SessionDigest(sessionToken), body: payload },
      { path: "/api/v1/stage4/hub/maxminddb/automatic", digest: stage4SessionDigest(sessionToken),
        body: Buffer.from(new URLSearchParams(command).toString()) },
    ]);
  } finally {
    await Promise.all([new Promise<void>(resolve => server.close(() => resolve())),
      new Promise<void>(resolve => bridge.close(() => resolve()))]);
    await rm(directory, { recursive: true, force: true });
  }
});

test("Stage IV refuses unsupported Windows host mutations before calling the backend", async () => {
  const db = { session: async (token: string) => token === sessionToken ? user : null,
    isCsrf: (_scope: string, _token: string, supplied: string) => supplied === csrf,
  } as unknown as Stage4Store;
  const backend = {} as PublicBackend;
  const server = createServer(databasePublicGateway({ db, backend, origin, sendCode: async () => false,
    sendResetLink: async () => false, capabilities: { hubMonitor: false, hubControl: false, tlsControl: false, geoip: "read" },
  }));
  try {
    await once(server.listen(0, "127.0.0.1"), "listening");
    const address = server.address();
    assert(address && typeof address !== "string");
    for (const [path, body] of [
      ["admin", JSON.stringify({ operation: "hublist.limit.set", max_entries: "12" })],
      ["maxminddb/automatic", "{}"], ["tls/renewal/check", "{}"], ["hub/status", undefined],
    ]) {
      const call = (headers: Record<string, string>) => new Promise<number>((resolve, reject) => {
        const req = request({ host: "127.0.0.1", port: address.port, path: "/stage4/v1/" + path,
          method: body === undefined ? "GET" : "POST", headers: { Host: host, Origin: origin,
            "X-DC24H-Stage4-IP": "192.0.2.10", ...(body === undefined ? {} : { "Content-Type": "application/json",
              "Content-Length": Buffer.byteLength(body) }), ...headers },
        }, response => { response.resume(); resolve(response.statusCode ?? 0); });
        req.on("error", reject); req.end(body);
      });
      assert.equal(await call({}), 401);
      const cookie = { Cookie: "__Host-dc24h_stage4_session=" + sessionToken };
      if (body !== undefined) assert.equal(await call(cookie), 403);
      assert.equal(await call({ ...cookie, "X-DC24H-Stage4-Csrf": csrf }), 501);
    }
  } finally { await new Promise<void>(resolve => server.close(() => resolve())); }
});

test("Windows Stage IV separates Staff TLS readiness from Owner renewal runs", async () => {
  const identity = { ...user.identity, role: "administrator" };
  const db = { session: async (token: string) => token === sessionToken ? { ...user, identity } : null,
    isCsrf: (_scope: string, _token: string, supplied: string) => supplied === csrf,
    allowed: async () => true, touch: async () => 1800,
  } as unknown as Stage4Store;
  const operations: string[] = [];
  const backend = {
    tlsRenewal: async (operation: string, digest: string) => {
      assert.equal(digest, stage4SessionDigest(sessionToken));
      operations.push(operation);
      return { schema: 1 };
    },
  } as unknown as PublicBackend;
  const server = createServer(databasePublicGateway({ db, backend, origin, sendCode: async () => false,
    sendResetLink: async () => false, capabilities: { hubMonitor: true, hubControl: true, tlsControl: true,
      windowsMaintenance: true, geoip: "manage" },
  }));
  try {
    await once(server.listen(0, "127.0.0.1"), "listening");
    const address = server.address();
    assert(address && typeof address !== "string");
    const send = (path: "check" | "run", supplied = csrf) => new Promise<number>((resolve, reject) => {
      const req = request({ host: "127.0.0.1", port: address.port, path: "/stage4/v1/tls/renewal/" + path,
        method: "POST", headers: { Host: host, Origin: origin, "X-DC24H-Stage4-IP": "192.0.2.10",
          "Content-Type": "application/json", "Content-Length": 2, "X-DC24H-Stage4-Csrf": supplied,
          Cookie: "__Host-dc24h_stage4_session=" + sessionToken },
      }, response => { response.resume(); resolve(response.statusCode ?? 0); });
      req.on("error", reject);
      req.end("{}");
    });
    assert.equal(await send("check"), 200);
    assert.equal(await send("run"), 403);
    identity.role = "owner";
    assert.equal(await send("run", ""), 403);
    assert.equal(await send("run"), 200);
    assert.deepEqual(operations, ["check", "run"]);
  } finally { await new Promise<void>(resolve => server.close(() => resolve())); }
});

test("Stage IV public read adapters enforce OTP session, role, method and revocation", async () => {
  let actor: typeof user | null = user;
  let revokeDuringRead = false, renewalUnavailable = false;
  let reads = 0, touched = 0;
  const operations: string[] = [];
  const db = {
    session: async () => actor,
    allowed: async () => true,
    touch: async () => {
      if (renewalUnavailable) throw Error("Session update unavailable");
      touched++;
      return 1800;
    },
    isCsrf: (scope: string, token: string, value: string) => scope === "session" && token === sessionToken && value === csrf,
  } as unknown as Stage4Store;
  const backend = {
    identitySummary: async () => { reads++; if (revokeDuringRead) actor = null;
      return { schema: 1, source: "stage4-account-service",
        accounts: { total: 4, active: 3, owners: 1, administrators: 1, registered: 2 },
        verified_emails: 3 }; },
    hubRead: async (endpoint: string) => {
      assert.ok(endpoint === "status" || endpoint === "users");
      reads++;
      if (revokeDuringRead) actor = null;
      return endpoint === "status" ? snapshot : { truncated: false, users: [] };
    },
    adminOperation: async (operation: string) => {
      operations.push(operation);
      if (operation === "session.idle.set") {
        renewalUnavailable = true;
        return { seconds: 60 };
      }
      return { maintenance: true, restart_required: true, next_after: null, events: [
        { id: "1", occurred_at: 4, action: "ownership.bootstrap", actor_id: "7", target_kind: "account",
          target_id: "7", outcome: "succeeded", proof: "private" },
      ] };
    },
  } as unknown as PublicBackend;
  const server = createServer(databasePublicGateway({
    db, backend, sendCode: async () => false, sendResetLink: async () => false, origin,
  }));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert(address && typeof address !== "string");
  const query = (path: string, options: { cookie?: boolean; method?: string; origin?: string;
      forwarded?: boolean; body?: string; background?: boolean } = {}) =>
    new Promise<{ code: number; text: string; cookies?: string[]; robots?: string | string[] }>((resolve, reject) => {
    const incoming = request({ hostname: "127.0.0.1", port: address.port,
      path: path.startsWith("/") ? path : "/stage4/v1/" + path, method: options.method ?? "GET",
      headers: { Host: host, "X-DC24H-Stage4-IP": "192.0.2.10",
        ...(options.cookie === false ? {} : { Cookie: "__Host-dc24h_stage4_session=" + sessionToken }),
        ...(options.origin ? { Origin: options.origin } : {}),
        ...(options.forwarded ? { "X-Forwarded-For": "192.0.2.99" } : {}),
        ...(options.background ? { "X-DC24H-Background-Refresh": "1" } : {}),
        ...(options.body ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(options.body),
          "X-DC24H-Stage4-Csrf": csrf } : {}),
      },
    }, res => {
      const chunks: Buffer[] = [];
      res.on("data", piece => chunks.push(piece as Buffer));
      res.on("end", () => resolve({ code: res.statusCode ?? 0,
        text: Buffer.concat(chunks).toString("utf8"), cookies: res.headers["set-cookie"],
        robots: res.headers["x-robots-tag"] }));
    });
    incoming.on("error", reject); incoming.end(options.body);
  });
  try {
    const anonymous = await query("identity-summary", { cookie: false });
    assert.equal(anonymous.code, 401);
    assert.equal(anonymous.robots, "noindex, nofollow");
    assert.equal((await query("identity-summary", { forwarded: true })).code, 403);
    assert.equal((await query("identity-summary", { origin: "https://evil.example" })).code, 403);
    assert.equal((await query("identity-summary", { method: "POST" })).code, 404);
    assert.equal((await query("telemetry")).code, 404);
    assert.equal((await query("users/list")).code, 404);
    assert.equal((await query("admin/access")).code, 404);
    const body = JSON.stringify({operation: "configuration.write", revision: "c".repeat(64),
      network_idle_timeout: "0", confirm_idle_off: "1"});
    for (const prefix of ["/admin-api/v1/", "/stage4/v1/"]) {
      for (const path of ["write", "restore"]) {
        assert.equal((await query(prefix + "management/configuration/" + path, {method:"POST", origin, body})).code, 404);
      }
    }
    assert.equal((await query("admin", {method:"POST", origin, body})).code, 400);
    const entry = JSON.stringify({ operation: "hublist.entry", action: "add", slot: "5",
      field: "port", value: "2501" });
    const limit = JSON.stringify({ operation: "hublist.limit.set", max_entries: "12" });
    user.identity.role = "administrator";
    assert.equal((await query("admin", { method: "POST", origin, body: entry })).code, 403);
    assert.equal((await query("admin", { method: "POST", origin, body: limit })).code, 403);
    user.identity.role = "owner";
    assert.equal((await query("admin", { method: "POST", origin, body: entry.replace('"5"', '"51"') })).code, 400);
    assert.deepEqual(operations, []);
    assert.equal(reads, 0);
    const summary = await query("identity-summary");
    assert.equal(summary.code, 200);
    assert.equal(JSON.parse(summary.text).data.accounts.total, 4);
    assert.equal(touched, 1);
    const background = await query("hub/status", { background: true });
    assert.equal(background.code, 200);
    assert.deepEqual(JSON.parse(background.text).data.chat, snapshot.chat);
    assert.equal(background.cookies, undefined);
    const backgroundSessions = await query("hub/users", { background: true });
    assert.equal(backgroundSessions.code, 200);
    assert.deepEqual(JSON.parse(backgroundSessions.text).data, { truncated: false, users: [] });
    assert.equal(backgroundSessions.cookies, undefined);
    assert.equal(touched, 1);
    assert.equal((await query("hub/status")).code, 200);
    assert.equal(touched, 2);
    user.identity.role = "registered";
    assert.equal((await query("identity-summary")).code, 403);
    assert.equal((await query("hub/status", { background: true })).code, 403);
    user.identity.role = "administrator";
    revokeDuringRead = true;
    assert.equal((await query("hub/status", { background: true })).code, 401);
    actor = user;
    assert.equal((await query("hub/users", { background: true })).code, 401);
    assert.equal(touched, 2);
    actor = user;
    user.identity.role = "moderator";
    const audit = JSON.stringify({ operation: "audit.list", after: "0" });
    const history = await query("admin", { method: "POST", origin, body: audit });
    assert.equal(history.code, 200);
    assert.equal(JSON.parse(history.text).data.events[0].action, "ownership.bootstrap");
    assert.doesNotMatch(history.text, /private|proof/);
    assert.equal((await query("admin", { method: "POST", origin, body: limit })).code, 403);
    user.identity.role = "registered";
    assert.equal((await query("admin", { method: "POST", origin, body: audit })).code, 403);
    assert.deepEqual(operations, ["audit.list"]);
    user.identity.role = "owner";
    const sessionPolicy = JSON.stringify({ operation: "session.idle.set", seconds: "60" });
    renewalUnavailable = true;
    const beforeWrite = await query("admin", { method: "POST", origin, body: sessionPolicy });
    assert.equal(beforeWrite.code, 503);
    assert.deepEqual(JSON.parse(beforeWrite.text), { error: "unavailable" });
    assert.deepEqual(operations, ["audit.list"]);
    renewalUnavailable = false;
    const afterWrite = await query("admin", { method: "POST", origin, body: sessionPolicy });
    assert.equal(afterWrite.code, 503);
    assert.deepEqual(JSON.parse(afterWrite.text), { error: "outcome_unknown" });
    assert.deepEqual(operations, ["audit.list", "session.idle.set"]);
  } finally {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});

test("hublist API validates numbered mutations and the target projection", () => {
  const command = { operation: "hublist.entry", action: "add", slot: "12", field: "address",
    value: "registry.example.test" };
  assert.equal(readAdminInput(command)?.operation, "hublist.entry");
  assert.equal(readAdminInput({ ...command, slot: "0" }), null);
  assert.equal(readAdminInput({ ...command, slot: "51" }), null);
  assert.equal(readAdminInput({ ...command, field: "port", value: "65536" }), null);
  assert.equal(readAdminInput({ ...command, field: "address", value: "https://registry.example.test:443" }), null);
  assert.equal(readAdminInput({ ...command, action: "del", field: "entry", value: "extra" }), null);
  assert.ok(readAdminInput({ ...command, action: "del", field: "entry", value: "" }));
  const limit = { operation: "hublist.limit.set", max_entries: "15" };
  assert.equal(readAdminInput(limit)?.values.max_entries, "15");
  assert.equal(readAdminInput({ ...limit, max_entries: "0" }), null);
  assert.equal(readAdminInput({ ...limit, max_entries: "51" }), null);

  const target = "adc://registry.example.test:2501";
  const data = { editable: true, enabled: false, ping_enabled: true, register_on_startup: true,
    registration_interval: 21600, address: "", website: "", network: "", owner: "",
    published: [], registration: null, targets: [target] };
  assert.equal(parseHublistSettings(data).entries, undefined);
  assert.throws(() => parseHublistSettings({ ...data, network: "\u0301Sieć" }));
  assert.throws(() => parseHublistSettings({ ...data, owner: "\u0300Właściciel" }));
  const entries = [null, { address: "", port: null, target: null }, null, null,
    { address: "registry.example.test", port: 2501, target }];
  assert.deepEqual(parseHublistSettings({ ...data, entries }).entries, entries);
  assert.throws(() => parseHublistSettings({ ...data, entries: entries.slice(0, 4) }));
  assert.throws(() => parseHublistSettings({ ...data, entries, targets: [] }));
  const manyTargets = Array.from({ length: 12 }, (_, i) => `https://registry${i}.example.test/${"a".repeat(180)}`);
  const manyEntries = manyTargets.map(target => ({ address: target, port: 443, target }));
  assert.deepEqual(parseHublistSettings({ ...data, max_entries: 12, entries: manyEntries, targets: manyTargets }).entries, manyEntries);
  assert.throws(() => parseHublistSettings({ ...data, max_entries: 7, entries: manyEntries, targets: manyTargets }));
});

test("the hub profile API accepts a complete bot profile and an optional login message setting", () => {
  const command = { operation: "hub.profile.set", name: "Polska", description: "Direct Connect", topic: "", };
  const bot = { bot_nickname: "PanelBot", bot_description: "Help with hub commands" };
  assert.ok(readAdminInput(command));
  const input = readAdminInput({ ...command, ...bot, send_user_info: "1" });
  assert.equal(input?.values.bot_nickname, bot.bot_nickname);
  assert.equal(input?.values.bot_description, bot.bot_description);
  assert.equal(input?.values.send_user_info, "1");
  assert.equal(readAdminInput({ ...command, send_user_info: "0" })?.values.send_user_info, "0");
  assert.equal(readAdminInput({ ...command, send_user_info: "2" }), null);
  const result = { name: command.name, description: command.description, topic: command.topic, ...bot,
    send_user_info: 1, editable: true };
  assert.deepEqual(input?.parse(result), result);
  assert.equal(readAdminInput({ ...command, bot_nickname: bot.bot_nickname }), null);
  assert.equal(readAdminInput({ ...command, ...bot, bot_nickname: "Panel Bot" }), null);
  assert.throws(() => input?.parse({ ...result, bot_description: undefined }));
  assert.throws(() => input?.parse({ ...result, send_user_info: "1" }));
});

test("the share limits API validates role keys and exact byte counts", () => {
  const command = { operation: "hub.share.set", scope: "administrator", min_share: "10737418240",
    max_share: "9223372036854775807" };
  assert.equal(readAdminInput(command)?.values.max_share, command.max_share);
  assert.ok(readAdminInput({ ...command, scope: "global", min_share: "0", max_share: "0" }));
  assert.equal(readAdminInput({ ...command, scope: "unknown" }), null);
  assert.equal(readAdminInput({ ...command, max_share: "9223372036854775808" }), null);
  assert.equal(readAdminInput({ ...command, min_share: "-1" }), null);
});

test("the user limits API accepts role cap zero and supports restoring configured values", () => {
  const command = { operation: "hub.users.set", scope: "global", max_users: "100" };
  assert.equal(readAdminInput(command)?.values.max_users, "100");
  assert.equal(readAdminInput({ ...command, max_users: "0" }), null);
  assert.ok(readAdminInput({ ...command, scope: "guest", max_users: "0" }));
  for (const scope of ["global", "guest"]) {
    assert.equal(readAdminInput({ ...command, scope, max_users: "default" })?.values.max_users, "default");
  }
  assert.equal(readAdminInput({ ...command, scope: "unknown" }), null);
  assert.equal(readAdminInput({ ...command, max_users: "65536" }), null);
  assert.equal(readAdminInput({ ...command, max_users: "defaults" }), null);
  assert.equal(readAdminInput({ ...command, expected_override: "default" })?.values.expected_override, "default");
  assert.equal(readAdminInput({ ...command, expected_override: "0" }), null);
  assert.equal(readAdminInput({ ...command, scope: "guest", expected_override: "0" })?.values.expected_override, "0");
  assert.equal(readAdminInput({ ...command, expected_override: "65536" }), null);
});

test("Stage IV requires explicit HTTP configuration and keeps the two cookie namespaces separate", async () => {
  const httpOrigin = "http://stage4.example.test";
  const db = {
    allowed: async () => true,
    csrf: () => csrf,
    session: async (token: string) => token === sessionToken ? user : null,
    touch: async () => 1800,
  } as unknown as Stage4Store;
  const dependencies = { db, backend: {} as PublicBackend, sendCode: async () => false, sendResetLink: async () => false };
  assert.throws(() => databasePublicGateway({ ...dependencies, origin: httpOrigin }), /Invalid WebAdmin origin/);

  const server = createServer(databasePublicGateway({ ...dependencies, origin: httpOrigin, allowHttp: true }));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const address = server.address();
    assert(address && typeof address !== "string");
    const query = (endpoint: string, browserOrigin = httpOrigin, cookie = "") =>
      new Promise<{ status: number | undefined; cookies: string[]; transport?: string }>((resolve, reject) => {
        const req = request({ hostname: "127.0.0.1", port: address.port, path: "/stage4/v1/" + endpoint,
          headers: { Host: host, Origin: browserOrigin, "X-DC24H-Stage4-IP": "192.0.2.10", Cookie: cookie },
        }, async res => {
          try {
            const chunks: Buffer[] = [];
            for await (const chunk of res) chunks.push(chunk as Buffer);
            const data = JSON.parse(Buffer.concat(chunks).toString()) as { transport?: string };
            resolve({ status: res.statusCode, cookies: res.headers["set-cookie"] ?? [], transport: data.transport });
          } catch (error) { reject(error); }
        });
        req.on("error", reject);
        req.end();
      });
    assert.equal((await query("challenge", origin)).status, 403);
    const challenge = await query("challenge");
    assert.equal(challenge.status, 200);
    assert.equal(challenge.transport, "http");
    assert.match(challenge.cookies[0]!, /^dc24h_stage4_email_init_http=/);
    assert.match(challenge.cookies[0]!, /; HttpOnly; SameSite=Strict$/);
    assert.doesNotMatch(challenge.cookies[0]!, /; Secure\b/);
    assert.equal((await query("session", httpOrigin, "__Host-dc24h_stage4_session=" + sessionToken)).status, 401);
    const session = await query("session", httpOrigin, "dc24h_stage4_session_http=" + sessionToken);
    assert.equal(session.status, 200);
    assert.equal(session.transport, "http");
  } finally {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});
