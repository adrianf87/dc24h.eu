import assert from "node:assert/strict";
import { test } from "node:test";
import { snapshot } from "./fixtures.ts";
import { apiCsrf, grant, harness } from "./remote-auth-fixture.ts";

test("slow final C++ grant check cannot present an expired observation as fresh", async () => {
  const h = harness(true, true);
  const login = await h.login();
  const cookie = login.cookies[0]!.split(";")[0]!;
  let checks = 0;
  h.state.managementGate = async () => {
    // The first check precedes the source read, the second follows it.
    if (++checks === 2) await new Promise(resolve => setTimeout(resolve, 220));
  };
  h.state.statusResponse = async () => ({ ...snapshot,
    observation: { schema: 1, observed_unix_ms: Date.now() - 9_900 },
    network: { ...snapshot.network, security_rejected: 0 },
  });
  const expired = await h.call("/remote/v1/summary", "GET", "", { cookie });
  assert.equal(expired.status, 503);
  assert.equal(expired.body, '{"error":"unavailable"}');
  checks = 0;
  h.state.managementGate = async () => {};
  h.state.statusResponse = async () => ({ ...snapshot,
    observation: { schema: 1, observed_unix_ms: Date.now() },
    network: { ...snapshot.network, security_rejected: 0 },
  });
  const recovered = await h.call("/remote/v1/summary", "GET", "", { cookie });
  assert.equal(recovered.status, 200);
  assert.equal(JSON.parse(recovered.body).incidents.state, "observed");
  assert.deepEqual(JSON.parse(recovered.body).incidents.events, []);
});

test("a revoked session cannot finish an earlier in-flight status read", async () => {
  const h = harness();
  const login = await h.login();
  const cookie = login.cookies[0]!.split(";")[0]!;
  let releaseStatus!: (value: unknown) => void;
  let started!: () => void;
  const statusStarted = new Promise<void>((resolve) => { started = resolve; });
  h.state.statusResponse = () => new Promise<unknown>((resolve) => { releaseStatus = resolve; started(); });
  const pending = h.call("/remote/v1/summary", "GET", "", { cookie });
  await statusStarted;
  h.state.allowed = false;
  const revoked = await h.call("/remote/v1/session", "GET", "", { cookie });
  assert.equal(revoked.status, 403);
  releaseStatus(snapshot);
  const stale = await pending;
  assert.equal(stale.status, 403);
  assert.ok(!stale.body.includes("uptime_seconds"));
  assert.equal((await h.call("/remote/v1/summary", "GET", "", { cookie })).status, 401);
});

test("evicting the oldest browser session cancels its outstanding status response", async () => {
  const h = harness();
  const logins = [];
  for (let i = 0; i < 4; i++) logins.push(await h.login());
  assert.ok(logins.every((result) => result.status === 200));
  const oldest = logins[0]!.cookies[0]!.split(";")[0]!;
  let releaseStatus!: (value: unknown) => void;
  let signalStatus!: () => void;
  const statusStarted = new Promise<void>((resolve) => { signalStatus = resolve; });
  h.state.statusResponse = () => new Promise<unknown>((resolve) => {
    releaseStatus = resolve;
    signalStatus();
  });
  const stale = h.call("/remote/v1/summary", "GET", "", { cookie: oldest });
  await statusStarted;
  h.advance(60_001); // Roll over the login budget, not the browser session.
  assert.equal((await h.login()).status, 200, "the fifth session evicts the oldest");
  releaseStatus(snapshot);
  const result = await stale;
  assert.equal(result.status, 403);
  assert.ok(!result.body.includes("uptime_seconds"));
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie: oldest })).status, 401);
});

test("status cannot expose metrics when access is revoked while the upstream read is in flight", async () => {
  const h = harness();
  const login = await h.login();
  const cookie = login.cookies[0]!.split(";")[0]!;
  let releaseStatus!: (value: unknown) => void;
  let started!: () => void;
  const statusStarted = new Promise<void>((resolve) => { started = resolve; });
  h.state.statusResponse = () => new Promise<unknown>((resolve) => {
    releaseStatus = resolve;
    started();
  });

  const pending = h.call("/remote/v1/summary", "GET", "", { cookie });
  await statusStarted;
  // No concurrent browser request forces a session recheck or deletes it.
  // The upstream may revoke the grant while the status API is still running.
  h.state.allowed = false;
  releaseStatus(snapshot);

  const denied = await pending;
  assert.equal(denied.status, 403);
  assert.equal(denied.body, '{"error":"forbidden"}');
  assert.ok(!denied.body.includes("uptime_seconds"));
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie })).status, 401);
});

test("a management outage during a status read never falls back to stale metrics", async () => {
  const h = harness();
  const login = await h.login();
  const cookie = login.cookies[0]!.split(";")[0]!;
  let releaseStatus!: (value: unknown) => void;
  let started!: () => void;
  const statusStarted = new Promise<void>((resolve) => { started = resolve; });
  h.state.statusResponse = () => new Promise<unknown>((resolve) => {
    releaseStatus = resolve;
    started();
  });

  const pending = h.call("/remote/v1/summary", "GET", "", { cookie });
  await statusStarted;
  h.state.managementFailure = 503;
  releaseStatus(snapshot);

  const denied = await pending;
  assert.equal(denied.status, 503);
  assert.equal(denied.body, '{"error":"unavailable"}');
  assert.ok(!denied.body.includes("uptime_seconds"));
});

test("parallel status reads all fail closed after mid-flight revocation and recover after fresh login", async () => {
  const h = harness();
  const login = await h.login();
  const cookie = login.cookies[0]!.split(";")[0]!;
  const count = 12;
  let started = 0;
  let signalAll!: () => void;
  let releaseStatus!: () => void;
  const allStarted = new Promise<void>((resolve) => { signalAll = resolve; });
  const statusGate = new Promise<void>((resolve) => { releaseStatus = resolve; });
  h.state.statusResponse = async () => {
    if (++started === count) signalAll();
    await statusGate;
    return snapshot;
  };
  const pending = Array.from({ length: count }, () => h.call("/remote/v1/summary", "GET", "", { cookie }));
  await allStarted;
  h.state.allowed = false;
  releaseStatus();
  const results = await Promise.all(pending);
  assert.ok(results.every((result) => result.status === 403 && result.body === '{"error":"forbidden"}'));
  assert.ok(results.every((result) => !result.body.includes("uptime_seconds")));
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie })).status, 401);
  h.state.allowed = true;
  const recovered = await h.login();
  assert.equal(recovered.status, 200);
  assert.equal((await h.call("/remote/v1/summary", "GET", "", {
    cookie: recovered.cookies[0]!.split(";")[0]!,
  })).status, 200);
});

test("login limiter caps password checks for a single actor", async () => {
  const h = harness();
  for (let i = 0; i < 5; i++) {
    const result = await h.login("7", "wrong");
    assert.equal(result.status, i < 4 ? 403 : 429);
  }
  assert.equal(h.calls.filter((call) => call === "POST /api/v1/admin/access").length, 4);
  assert.equal(h.calls.includes("GET /api/v1/status"), false);
});

test("bounded burst of login and anonymous requests cannot bypass rate limits or expose the API", async () => {
  // Deterministic in-process pressure test, never an external load generator.
  const h = harness();
  let admitted = 0;
  let signalAdmitted!: () => void;
  let releaseLogins!: () => void;
  const allAdmitted = new Promise<void>(resolve => { signalAdmitted = resolve; });
  const held = new Promise<void>(resolve => { releaseLogins = resolve; });
  h.state.managementGate = async () => {
    if (++admitted === 4) signalAdmitted();
    await held;
  };
  const attempts = Promise.all(Array.from({ length: 16 }, () => h.login()));
  await allAdmitted;
  try {
    const responses = await Promise.all(Array.from({ length: 128 }, (_, index) =>
      h.call(index % 2 ? "/remote/v1/summary" : "/remote/v1/not-allowed")));
    assert.equal(responses.filter((response) => response.status === 401).length, 64);
    assert.equal(responses.filter((response) => response.status === 404).length, 64);
    assert.ok(responses.every((response) => !response.body.includes(grant) && !response.body.includes(apiCsrf)));
    assert.equal(h.calls.filter((item) => item === "GET /api/v1/status").length, 0);
    assert.ok(!h.events.includes("login_ok"), "all admitted logins are held during the anonymous requests");
  } finally { releaseLogins(); }
  const attempted = await attempts;
  assert.equal(attempted.filter((response) => response.status === 200).length, 4);
  assert.equal(attempted.filter((response) => response.status === 429).length, 12);
  assert.equal(h.calls.filter((item) => item === "POST /api/v1/admin/access").length, 4);
  const cookies = attempted.filter((response) => response.status === 200)
    .map((response) => response.cookies[0]!.split(";")[0]!);
  assert.equal(new Set(cookies).size, 4);
  for (const cookie of cookies) {
    assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie })).status, 200);
  }
});

test("64 simultaneous failed status reads return no stale data and recover after API restoration", async () => {
  const h = harness();
  const issued = await h.login();
  const cookie = issued.cookies[0]!.split(";")[0]!;
  const summary = () => h.call("/remote/v1/summary", "GET", "", { cookie });
  const before = await summary();
  assert.equal(before.status, 200);
  assert.equal(JSON.parse(before.body).network.accepted_connections, snapshot.network.accepted_connections);
  const count = 64;
  let started = 0;
  let signalAll!: () => void;
  let release!: () => void;
  const allStarted = new Promise<void>((resolve) => { signalAll = resolve; });
  const gate = new Promise<void>((resolve) => { release = resolve; });
  h.state.statusResponse = async () => {
    if (++started === count) signalAll();
    await gate;
    throw new Error("PRIVATE_DATABASE_FAILURE_DO_NOT_LEAK");
  };
  const pending = Array.from({ length: count }, summary);
  await allStarted;
  release();
  const results = await Promise.all(pending);
  assert.ok(results.every((response) => response.status === 503 && response.body === '{"error":"unavailable"}'));
  assert.ok(results.every((response) => !response.body.includes("PRIVATE_DATABASE_FAILURE_DO_NOT_LEAK")));
  const accepted = snapshot.network.accepted_connections + 1;
  h.state.statusResponse = async () => ({ ...snapshot, network: { ...snapshot.network, accepted_connections: accepted } });
  const recovered = await summary();
  assert.equal(recovered.status, 200);
  assert.equal(JSON.parse(recovered.body).network.accepted_connections, accepted);
  assert.ok(h.events.includes("api_unavailable"));
});

test("an expired challenge cannot be used by completing a slow login body", async () => {
  const h = harness();
  const issued = await h.call("/remote/v1/challenge");
  assert.equal(issued.status, 200);
  const body = JSON.stringify({ actor_id: "7", password: "correct", otp: "000000" });
  let finishBody!: () => void;
  const bodyGate = new Promise<void>((resolve) => { finishBody = resolve; });
  const pending = h.call("/remote/v1/login", "POST", body, {
    cookie: issued.cookies[0]!.split(";")[0]!,
    "x-dc24h-remote-csrf": (JSON.parse(issued.body) as { csrf: string }).csrf,
  }, bodyGate);
  h.advance(120_001);
  finishBody();
  const result = await pending;
  assert.equal(result.status, 403);
  assert.equal(result.body, '{"error":"login_refused"}');
  assert.equal(h.calls.includes("POST /api/v1/admin/access"), false);
});

test("a session expiring during a delayed status request cannot return protected metrics", async () => {
  const h = harness();
  const login = await h.login();
  assert.equal(login.status, 200);
  const sessionCookie = login.cookies[0]!.split(";")[0]!;
  let releaseStatus!: (value: unknown) => void;
  let signalStarted!: () => void;
  const statusStarted = new Promise<void>((resolve) => { signalStarted = resolve; });
  h.state.statusResponse = () => new Promise<unknown>((resolve) => {
    releaseStatus = resolve;
    signalStarted();
  });
  const pending = h.call("/remote/v1/summary", "GET", "", { cookie: sessionCookie });
  await statusStarted;
  h.advance(600_001);
  releaseStatus(snapshot);
  const result = await pending;
  assert.equal(result.status, 401);
  assert.equal(result.body, '{"error":"unauthorized"}');
  assert.ok(!result.body.includes("uptime_seconds"));
});

test("a session expiring during authorization cannot renew its idle deadline", async () => {
  const h = harness();
  const login = await h.login();
  assert.equal(login.status, 200);
  const sessionCookie = login.cookies[0]!.split(";")[0]!;
  let releaseAuth!: () => void;
  let signalStarted!: () => void;
  const authStarted = new Promise<void>((resolve) => { signalStarted = resolve; });
  h.state.managementGate = () => new Promise<void>((resolve) => {
    releaseAuth = resolve;
    signalStarted();
  });
  const pending = h.call("/remote/v1/session", "GET", "", { cookie: sessionCookie });
  await authStarted;
  h.advance(120_001);
  releaseAuth();
  const result = await pending;
  assert.equal(result.status, 401);
  assert.equal(result.body, '{"error":"unauthorized"}');
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie: sessionCookie })).status, 401);
});

test("a successful re-login rotates the browser session and refuses the previous cookie", async () => {
  const h = harness();
  const initial = await h.login();
  assert.equal(initial.status, 200);
  const oldCookie = initial.cookies[0]!.split(";")[0]!;
  const failed = await h.login("7", "wrong", oldCookie);
  assert.equal(failed.status, 403);
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie: oldCookie })).status, 200);
  const renewed = await h.login("7", "correct", oldCookie);
  assert.equal(renewed.status, 200);
  const nextCookie = renewed.cookies[0]!.split(";")[0]!;
  assert.notEqual(nextCookie, oldCookie);
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie: oldCookie })).status, 401);
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie: nextCookie })).status, 200);
});
