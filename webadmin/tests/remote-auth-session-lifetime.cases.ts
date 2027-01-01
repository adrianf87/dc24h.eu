import assert from "node:assert/strict";
import { test } from "node:test";
import { snapshot } from "./fixtures.ts";
import { harness } from "./remote-auth-fixture.ts";

test("a session created after delayed login authorization gets a fresh lifetime", async () => {
  const h = harness();
  let release!: () => void;
  let started!: () => void;
  const pendingAuth = new Promise<void>((resolve) => { started = resolve; });
  h.state.managementGate = () => new Promise<void>((resolve) => {
    release = resolve;
    started();
  });
  const pendingLogin = h.login();
  await pendingAuth;
  // The lifetime starts after authorization, but the one-use challenge must
  // still be within its two-minute acceptance window.
  h.advance(60_001);
  h.state.managementGate = async () => {};
  release();
  const loggedIn = await pendingLogin;
  assert.equal(loggedIn.status, 200);
  const cookie = loggedIn.cookies[0]!.split(";")[0]!;
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie })).status, 200);
  h.advance(120_001);
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie })).status, 401);
});

test("authentication cannot mint a session after its challenge expires during C++ grant verification", async () => {
  const h = harness();
  let release!: () => void;
  let entered!: () => void;
  const started = new Promise<void>(resolve => { entered = resolve; });
  h.state.managementGate = () => new Promise<void>(resolve => { release = resolve; entered(); });
  const pending = h.login();
  await started;
  h.advance(120_001);
  release();
  const refused = await pending;
  assert.equal(refused.status, 403);
  assert.ok(!refused.cookies.some(value => value.startsWith("dc24h_remote=")));
});

test("browser sessions have independent CSRF tokens and logout revokes only its own cookie", async () => {
  const h = harness();
  const first = await h.login();
  const second = await h.login();
  assert.equal(first.status, 200);
  assert.equal(second.status, 200);
  const firstCookie = first.cookies[0]!.split(";")[0]!;
  const secondCookie = second.cookies[0]!.split(";")[0]!;
  const firstCsrf = JSON.parse(first.body).csrf as string;
  const secondCsrf = JSON.parse(second.body).csrf as string;
  assert.notEqual(firstCookie, secondCookie);
  assert.notEqual(firstCsrf, secondCsrf);
  for (const response of [first, second]) {
    assert.match(response.cookies[0]!, /Path=\/remote\/v1; HttpOnly; Secure; SameSite=Strict; Max-Age=600/);
  }
  const body = "{}";
  const wrongCsrf = await h.call("/remote/v1/logout", "POST", body, {
    cookie: firstCookie, "x-dc24h-remote-csrf": secondCsrf,
  });
  assert.equal(wrongCsrf.status, 403);
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie: firstCookie })).status, 200);
  const foreignOrigin = await h.call("/remote/v1/logout", "POST", body, {
    cookie: firstCookie, origin: "https://evil.example", "x-dc24h-remote-csrf": firstCsrf,
  });
  assert.equal(foreignOrigin.status, 403);
  const missingOrigin = await h.call("/remote/v1/logout", "POST", body, {
    cookie: firstCookie, origin: "", "x-dc24h-remote-csrf": firstCsrf,
  });
  assert.equal(missingOrigin.status, 403);
  const logout = await h.call("/remote/v1/logout", "POST", body, {
    cookie: firstCookie, "x-dc24h-remote-csrf": firstCsrf,
  });
  assert.equal(logout.status, 200);
  assert.deepEqual(logout.cookies, []);
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie: firstCookie })).status, 401);
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie: secondCookie })).status, 200);
});

test("four sessions survive concurrent login, with oldest evicted on the fifth", async () => {
  const h = harness();
  const logins = await Promise.all(Array.from({ length: 4 }, () => h.login()));
  assert.ok(logins.every((result) => result.status === 200));
  const cookies = logins.map((result) => result.cookies[0]!.split(";")[0]!);
  assert.equal(new Set(cookies).size, 4);
  h.advance(60_001); // Reset the per-actor login budget, before the idle deadline.
  for (const cookie of cookies) {
    assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie })).status, 200);
  }
  const fifth = await h.login();
  assert.equal(fifth.status, 200);
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie: cookies[0]! })).status, 401);
  for (const cookie of [...cookies.slice(1), fifth.cookies[0]!.split(";")[0]!]) {
    assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie })).status, 200);
  }
});

test("an old cookie cannot be restored after a gateway process restart", async () => {
  const before = harness();
  const issued = await before.login();
  assert.equal(issued.status, 200);
  const oldCookie = issued.cookies[0]!.split(";")[0]!;
  const after = harness(); // In-memory sessions are intentionally never persisted.
  assert.equal((await after.call("/remote/v1/summary", "GET", "", { cookie: oldCookie })).status, 401);
  assert.equal(after.calls.length, 0);
});

test("successful reads report the renewed idle lifetime capped by absolute expiration", async () => {
  const h = harness();
  const header = "X-DC24H-Remote-Expires-In-Ms";
  const issued = await h.login();
  assert.equal(issued.status, 200);
  assert.equal(JSON.parse(issued.body).expires_in, 120);
  assert.equal(Number(issued.headers[header]), 120_000);
  const cookie = issued.cookies[0]!.split(";")[0]!;
  const request = (name: string) => h.call("/remote/v1/" + name, "GET", "", { cookie });

  for (let minute = 1; minute < 9; minute++) {
    h.advance(60_000);
    assert.equal(Number((await request("session")).headers[header]), 120_000);
  }

  h.advance(90_000);
  h.state.statusResponse = async () => {
    h.advance(1250);
    return snapshot;
  };
  const lastSummary = await request("summary");
  assert.equal(lastSummary.status, 200);
  assert.equal(Number(lastSummary.headers[header]), 28_750);
  h.advance(28_749);
  const lastSession = await request("session");
  assert.equal(lastSession.status, 200);
  assert.equal(Number(lastSession.headers[header]), 1);
  assert.equal(JSON.parse(lastSession.body).expires_in, 1);
  h.advance(1);
  const expired = await request("summary");
  assert.equal(expired.status, 401);
  assert.equal(expired.headers[header], undefined);
});

test("absolute session lifetime expires at ten minutes despite regular activity", async () => {
  const h = harness();
  const result = await h.login();
  assert.equal(result.status, 200);
  const cookie = result.cookies[0]!.split(";")[0]!;
  for (let minute = 1; minute < 10; minute++) {
    h.advance(60_000);
    assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie })).status, 200);
  }
  h.advance(60_000);
  assert.equal((await h.call("/remote/v1/summary", "GET", "", { cookie })).status, 401);
  assert.equal(h.calls.includes("GET /api/v1/status"), false);
});

test("backwards clock jumps revoke sessions and previously issued login challenges", async () => {
  const h = harness();
  const authenticated = await h.login();
  assert.equal(authenticated.status, 200);
  const session = authenticated.cookies[0]!.split(";")[0]!;
  const issued = await h.call("/remote/v1/challenge");
  assert.equal(issued.status, 200);
  const challenge = JSON.parse(issued.body).csrf as string;
  const accessBefore = h.calls.filter(c => c === "POST /api/v1/admin/access").length;
  h.advance(-5_000);
  assert.equal((await h.call("/remote/v1/challenge")).status, 200);
  h.advance(5_000);
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie: session })).status, 401,
    "an old browser session remains revoked after the clock recovers");
  const result = await h.call("/remote/v1/login", "POST",
    JSON.stringify({ actor_id: "7", password: "correct", otp: "000000" }), {
      cookie: issued.cookies[0]!.split(";")[0]!, "x-dc24h-remote-csrf": challenge,
    });
  assert.equal(result.status, 403, "old challenge cannot become valid for a longer period");
  assert.equal(h.calls.filter(c => c === "POST /api/v1/admin/access").length, accessBefore);
});

test("a delayed summary refusal leaves a replacement browser cookie intact", async () => {
  const h = harness();
  const initial = await h.login();
  const oldCookie = initial.cookies[0]!.split(";")[0]!;
  let release!: () => void;
  let entered!: () => void;
  const waiting = new Promise<void>((resolve) => { entered = resolve; });
  h.state.statusResponse = async () => {
    await new Promise<void>((resolve) => { release = resolve; entered(); });
    return snapshot;
  };
  const pending = h.call("/remote/v1/summary", "GET", "", { cookie: oldCookie });
  await waiting;
  const replacement = await h.login("7", "correct", oldCookie);
  release();
  assert.equal(replacement.status, 200);
  const stale = await pending;
  assert.equal(stale.status, 403);
  assert.equal(stale.body, '{"error":"forbidden"}');
  assert.deepEqual(stale.cookies, []);
  const oldSession = await h.call("/remote/v1/session", "GET", "", { cookie: oldCookie });
  assert.equal(oldSession.status, 401);
  assert.deepEqual(oldSession.cookies, []);
  const cookie = replacement.cookies[0]!.split(";")[0]!;
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie })).status, 200);
});
