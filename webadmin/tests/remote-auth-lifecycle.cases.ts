import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { test } from "node:test";
import type { ServerResponse } from "node:http";
import { snapshot } from "./fixtures.ts";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type Failure, harness, token } from "./remote-auth-fixture.ts";

test("private Unix HTTP rejects login and status transport faults and recovers", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "dc24h-remote-api-"));
  const socket = join(dir, "api.sock");
  const h = harness(true, false, undefined, undefined, socket);
  const validStatus = JSON.stringify(snapshot);
  const sendStatus = (res: ServerResponse) => res.end(validStatus);
  let statusResponse: (res: ServerResponse) => void = sendStatus;
  let invalidProofResponse: "media" | "schema" | undefined;
  const server = createServer(async (req, res) => {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    if (req.url === "/api/v1/status") {
      statusResponse(res);
      return;
    }
    let response: unknown;
    try {
      const config = { socket, token };
      if (req.url === "/api/v1/admin/access") {
        const parts = [];
        for await (const part of req) parts.push(part as Buffer);
        if (invalidProofResponse === "media") {
          res.setHeader("Content-Type", "text/plain").end("private proof response");
          return;
        }
        if (invalidProofResponse === "schema") {
          res.end('{"unexpected":"private proof response"}');
          return;
        }
        response = await h.fakeUpstream(config, req.url, "POST", Buffer.concat(parts).toString());
      } else if (req.url === "/api/v1/management") {
        const session = {
          grant: String(req.headers["x-dc24h-admin-grant"]), apiSession: String(req.headers["x-dc24h-session"]),
          apiCsrf: String(req.headers["x-dc24h-csrf"]), mfaVerified: true as const,
          actor: "7", csrf: "", created: 0, used: 0, pendingLogouts: 0, passkeyEpoch: 0,
        };
        response = await h.fakeUpstream(config, req.url, "GET", "", session);
      }
      res.end(JSON.stringify(response));
    } catch (error) {
      res.writeHead((error as Failure).status ?? 500, { "Content-Type": "text/plain" }).end("private denial");
    }
  });
  t.after(async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve) => { server.close(() => resolve()); });
    rmSync(dir, { recursive: true, force: true });
  });
  const unavailableLogin = async () => {
    const priorEvents = h.events.length;
    const { status, body, cookies, headers } = await h.login();
    assert.deepEqual({ status, body, cookies }, { status: 503, body: '{"error":"unavailable"}', cookies: [] });
    assert.equal(headers["X-DC24H-Remote-Expires-In-Ms"], undefined);
    assert.deepEqual(h.events.slice(priorEvents), ["api_unavailable"]);
  };
  await unavailableLogin();
  server.listen(socket);
  await once(server, "listening");
  invalidProofResponse = "media";
  await unavailableLogin();
  invalidProofResponse = "schema";
  await unavailableLogin();
  invalidProofResponse = undefined;
  h.advance(60_001);

  const login = await h.login();
  assert.equal(login.status, 200);
  const cookie = login.cookies[0]!.split(";")[0]!;
  const summary = () => h.call("/remote/v1/summary", "GET", "", { cookie });
  assert.equal((await summary()).status, 200);
  const failures: Record<string, (res: ServerResponse) => void> = {
    "duplicate media type": (res) => res.setHeader("Content-Type", ["application/json", "text/plain"]).end(validStatus),
    "invalid UTF-8": (res) => res.end(Buffer.concat([Buffer.from('{"private":"'), Buffer.of(0xff),
      Buffer.from('",' + validStatus.slice(1))])),
    oversized: (res) => res.end(Buffer.alloc(65_537, 0x20)),
    truncated: (res) => {
      res.setHeader("Content-Length", 100);
      res.write('{"private":"truncated"', () => res.socket?.end());
    },
    "absolute deadline": (res) => {
      res.write(" ");
      const interval = setInterval(() => res.write(" "), 100);
      const finish = setTimeout(() => res.end(validStatus), 5500);
      res.once("close", () => { clearInterval(interval); clearTimeout(finish); });
    },
  };
  for (const [name, respond] of Object.entries(failures)) {
    statusResponse = respond;
    const refused = await summary();
    assert.equal(refused.status, 503, name);
    assert.equal(refused.body, '{"error":"unavailable"}', name);
    statusResponse = sendStatus;
    assert.equal((await summary()).status, 200, name);
  }
  h.state.managementFailure = 403;
  const revoked = await summary();
  assert.equal(revoked.status, 403);
  assert.equal(revoked.body, '{"error":"forbidden"}');
  h.state.managementFailure = 0;
  assert.equal((await summary()).status, 401);
  const fresh = await h.login();
  assert.equal(fresh.status, 200);
  assert.equal((await h.call("/remote/v1/summary", "GET", "", { cookie: fresh.cookies[0]!.split(";")[0]! })).status, 200);
});

test("concurrent reuse of a login challenge authenticates at most once", async () => {
  const h = harness();
  const challenge = await h.call("/remote/v1/challenge");
  assert.equal(challenge.status, 200);
  const cookie = challenge.cookies[0]!.split(";")[0]!;
  const csrf = (JSON.parse(challenge.body) as { csrf: string }).csrf;
  const body = JSON.stringify({ actor_id: "7", password: "correct", otp: "000000" });
  const headers = { cookie, "x-dc24h-remote-csrf": csrf };
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const pending = h.call("/remote/v1/login", "POST", body, headers, gate);
  const replay = await h.call("/remote/v1/login", "POST", body, headers);
  assert.equal(replay.status, 403);
  release();
  assert.equal((await pending).status, 200);
  assert.equal(h.calls.filter((item) => item === "POST /api/v1/admin/access").length, 1);
});

test("logout denies a summary that is still waiting on the private API", async () => {
  const h = harness();
  const login = await h.login();
  const cookie = login.cookies[0]!.split(";")[0]!;
  const csrf = (JSON.parse(login.body) as { csrf: string }).csrf;
  let releaseStatus!: (value: unknown) => void;
  let signalStarted!: () => void;
  const statusStarted = new Promise<void>((resolve) => { signalStarted = resolve; });
  h.state.statusResponse = () => new Promise<unknown>((resolve) => {
    releaseStatus = resolve;
    signalStarted();
  });
  const inFlight = h.call("/remote/v1/summary", "GET", "", { cookie });
  await statusStarted;
  const loggedOut = await h.call("/remote/v1/logout", "POST", "{}", {
    cookie, "x-dc24h-remote-csrf": csrf,
  });
  assert.equal(loggedOut.status, 200);
  releaseStatus(snapshot);
  const stale = await inFlight;
  assert.equal(stale.status, 403);
  assert.ok(!stale.body.includes("uptime_seconds"));
  assert.equal((await h.call("/remote/v1/summary", "GET", "", { cookie })).status, 401);
});

test("two concurrent re-logins cannot leave an orphaned session from one old cookie", async () => {
  const h = harness();
  const initial = await h.login();
  assert.equal(initial.status, 200);
  const oldCookie = initial.cookies[0]!.split(";")[0]!;
  const releases: Array<() => void> = [];
  let bothStarted!: () => void;
  const ready = new Promise<void>((resolve) => { bothStarted = resolve; });
  h.state.managementGate = () => new Promise<void>((resolve) => {
    releases.push(resolve);
    if (releases.length === 2) bothStarted();
  });
  const firstPending = h.login("7", "correct", oldCookie);
  const secondPending = h.login("7", "correct", oldCookie);
  await ready;
  h.state.managementGate = async () => {};
  releases[0]!();
  const first = await firstPending;
  assert.equal(first.status, 200);
  releases[1]!();
  const second = await secondPending;
  assert.equal(second.status, 403, "the second login must not outlive a replaced browser session");
  const activeCookie = first.cookies[0]!.split(";")[0]!;
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie: oldCookie })).status, 401);
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie: activeCookie })).status, 200);
});

test("logout cancels an in-flight re-login tied to the same session", async () => {
  const h = harness();
  const initial = await h.login();
  const oldCookie = initial.cookies[0]!.split(";")[0]!;
  const oldCsrf = (JSON.parse(initial.body) as { csrf: string }).csrf;
  let release!: () => void;
  let started!: () => void;
  const ready = new Promise<void>((resolve) => { started = resolve; });
  h.state.managementGate = () => new Promise<void>((resolve) => {
    release = resolve;
    started();
  });
  const pending = h.login("7", "correct", oldCookie);
  await ready;
  h.state.managementGate = async () => {};
  const logout = await h.call("/remote/v1/logout", "POST", "{}", {
    cookie: oldCookie, "x-dc24h-remote-csrf": oldCsrf,
  });
  assert.equal(logout.status, 200);
  release();
  assert.equal((await pending).status, 403);
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie: oldCookie })).status, 401);
});

test("a challenge issued before logout cannot sign the browser back in", async () => {
  const h = harness();
  const initial = await h.login();
  assert.equal(initial.status, 200);
  const oldCookie = initial.cookies[0]!.split(";")[0]!;
  const issued = await h.call("/remote/v1/challenge", "GET", "", { cookie: oldCookie });
  assert.equal(issued.status, 200);
  const logout = await h.call("/remote/v1/logout", "POST", "{}", {
    cookie: oldCookie, "x-dc24h-remote-csrf": (JSON.parse(initial.body) as { csrf: string }).csrf,
  });
  assert.equal(logout.status, 200);

  const before = h.calls.length;
  const late = await h.call("/remote/v1/login", "POST", JSON.stringify({ actor_id: "7", password: "correct", otp: "000000" }), {
    cookie: issued.cookies[0]!.split(";")[0]!,
    "x-dc24h-remote-csrf": (JSON.parse(issued.body) as { csrf: string }).csrf,
  });
  assert.equal(late.status, 403);
  assert.equal(h.calls.length, before, "a stale challenge must not reach password verification");
  assert.deepEqual(late.cookies, [], "a refusal must not clear a newer challenge cookie");
  const fresh = await h.login("7", "correct", oldCookie);
  assert.equal(fresh.status, 200, "a new challenge may start with a revoked cookie still in the browser");
  assert.deepEqual(logout.cookies, [], "a delayed logout response must not clear a newer session cookie");
});

test("an older signed-out challenge cannot replace a sibling tab's active login", async () => {
  const h = harness();
  const issued = await h.call("/remote/v1/challenge");
  const accepted = await h.login();
  assert.equal(accepted.status, 200);
  const cookie = accepted.cookies[0]!.split(";")[0]!;
  const before = h.calls.length;
  const late = await h.call("/remote/v1/login", "POST", JSON.stringify({ actor_id: "7", password: "correct", otp: "000000" }), {
    cookie: issued.cookies[0]!.split(";")[0]! + "; " + cookie,
    "x-dc24h-remote-csrf": (JSON.parse(issued.body) as { csrf: string }).csrf,
  });
  assert.equal(late.status, 403);
  assert.equal(h.calls.length, before);
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie })).status, 200);
});

test("a delayed logout prevents a replacement login while its body is pending", async () => {
  const h = harness();
  const initial = await h.login();
  assert.equal(initial.status, 200);
  const oldCookie = initial.cookies[0]!.split(";")[0]!;
  const csrf = (JSON.parse(initial.body) as { csrf: string }).csrf;

  let finishBody!: () => void;
  const bodyGate = new Promise<void>((resolve) => { finishBody = resolve; });
  const pendingLogout = h.call("/remote/v1/logout", "POST", "{}", {
    cookie: oldCookie, "x-dc24h-remote-csrf": csrf,
  }, bodyGate);

  const invalidParallelLogout = await h.call("/remote/v1/logout", "POST", "{", {
    cookie: oldCookie, "x-dc24h-remote-csrf": csrf,
  });
  assert.equal(invalidParallelLogout.status, 400);
  const renewed = await h.login("7", "correct", oldCookie);
  assert.equal(renewed.status, 403, "an in-flight logout must prevent re-authentication");
  finishBody();

  const logout = await pendingLogout;
  assert.equal(logout.status, 200);
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie: oldCookie })).status, 401);
  assert.equal(h.calls.filter((item) => item === "GET /api/v1/status").length, 0);
});
