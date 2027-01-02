import assert from "node:assert/strict";
import { createServer, request } from "node:http";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { databasePublicGateway } from "../server/public-gateway.ts";
import { MAXMINDDB_EDITIONS } from "../src/lib/maxminddb.ts";
import { publicBackend } from "../server/public-backend.ts";
import type { PublicBackend } from "../server/public-backend.ts";
import { stage4SessionDigest } from "../server/stage4-store.ts";
import type { Stage4Store } from "../server/stage4-store.ts";
import { quotedBanBatch } from "./fixtures.ts";
import { csrf, host, origin, sessionToken, user } from "./stage4-read-api-fixture.ts";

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
