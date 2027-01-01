import assert from "node:assert/strict";
import { test } from "node:test";
import { initializeIncidentJournal, openIncidentJournal } from "../server/remote-incident-journal.ts";
import { snapshot } from "./fixtures.ts";
import { initializeRemoteRateLimitStore, openRemoteRateLimitStore } from "../server/remote-rate-limit-store.ts";
import { mkdtempSync, chmodSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { apiSession, grant, harness, token } from "./remote-auth-fixture.ts";

test("password and passkey login budgets cannot reset by restarting the gateway", async () => {
  const dir = mkdtempSync(join(tmpdir(), "dc24h-gateway-limit-")); chmodSync(dir, 0o700);
  try {
    const path = join(dir, "limits.json");
    initializeRemoteRateLimitStore(path);
    const first = harness(true, true, openRemoteRateLimitStore(path, token));
    for (let n = 0; n < 4; n++) assert.equal((await first.login("7", "bad")).status, 403);
    const afterRestart = harness(true, true, openRemoteRateLimitStore(path, token));
    assert.equal((await afterRestart.login()).status, 429, "new process must honor prior actor budget");
    assert.equal(afterRestart.calls.includes("POST /api/v1/admin/access"), false,
      "blocked attempts must never reach the C++ password verifier");
    afterRestart.advance(60_001);
    const accepted = await afterRestart.login();
    assert.equal(accepted.status, 200, "bounded lockout eventually recovers");
    const cookie = accepted.cookies[0]!.split(";")[0]!;
    chmodSync(path, 0o644);
    assert.equal((await afterRestart.call("/remote/v1/session", "GET", "", { cookie })).status, 503,
      "limiter loss must invalidate existing authenticated sessions");
    assert.ok(afterRestart.events.includes("rate_limiter_unavailable"));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("login accepts current administrator and Owner, but never substitutes an actor", async () => {
  for (const role of ["administrator", "owner"]) {
    const h = harness();
    h.state.role = role;
    const login = await h.login();
    assert.equal(login.status, 200, role);
    assert.equal(JSON.parse(login.body).mfa, true);
    assert.ok(h.events.includes("mfa_ok"));
    assert.ok(login.cookies[0]?.includes("HttpOnly; Secure; SameSite=Strict"));
    assert.ok(!login.body.includes(grant) && !login.body.includes(apiSession) && !login.body.includes("correct"));
    assert.deepEqual(h.calls, ["POST /api/v1/admin/access", "GET /api/v1/management"]);
  }
  for (const change of [
    (h: ReturnType<typeof harness>) => { h.state.actor = "8"; },
    (h: ReturnType<typeof harness>) => { h.state.role = "operator"; },
    (h: ReturnType<typeof harness>) => { h.state.active = false; },
    (h: ReturnType<typeof harness>) => { h.state.allowed = false; },
  ]) {
    const h = harness();
    change(h);
    const refused = await h.login();
    assert.equal(refused.status, 403);
    assert.equal(refused.body, '{"error":"login_refused"}');
    assert.ok(!h.calls.includes("GET /api/v1/status"));
    assert.ok(!refused.body.includes("correct"));
  }
});

test("MFA is required after private access authorization and is audited without leaking codes", async () => {
  for (const [accepted, failure, expected] of [[false, false, 403], [true, true, 503]] as const) {
    const h = harness();
    h.state.mfaAccepted = accepted;
    h.state.mfaFailure = failure;
    const response = await h.login();
    assert.equal(response.status, expected);
    assert.deepEqual(h.calls, ["POST /api/v1/admin/access", "GET /api/v1/management"]);
    assert.ok(!response.cookies.some((item) => item.startsWith("dc24h_remote=")));
    assert.ok(!JSON.stringify(h.events).includes("000000"));
    if (!failure) assert.ok(h.events.includes("mfa_refused"));
  }
  const absent = harness(false);
  assert.equal((await absent.login()).status, 503, "no configured verifier cannot mint a session");
  const invalid = harness();
  assert.equal((await invalid.login("7", "correct", "", "123456")).status, 403);
  assert.ok(invalid.events.includes("mfa_refused"));
});

test("strict durable audit refuses successful logins on missing records and revokes sessions after sink loss", async () => {
  const fail = harness(true, true);
  fail.state.auditFailure = true;
  const denied = await fail.login();
  assert.equal(denied.status, 503);
  assert.equal(denied.body, '{"error":"unavailable"}');
  assert.ok(!denied.cookies.some(c => c.startsWith("dc24h_remote=")));
  const healthy = harness(true, true);
  const accepted = await healthy.login();
  assert.equal(accepted.status, 200);
  const cookie = accepted.cookies[0]!.split(";")[0]!;
  healthy.state.auditHealthy = false;
  assert.equal((await healthy.call("/remote/v1/summary", "GET", "", { cookie })).status, 503);
  healthy.state.auditHealthy = true;
  assert.equal((await healthy.call("/remote/v1/summary", "GET", "", { cookie })).status, 401,
    "an unhealthy audit sink revokes all existing browser sessions");
});

test("audit loss during an upstream summary read suppresses the result and invalidates the session", async () => {
  const h = harness(true, true);
  const login = await h.login();
  assert.equal(login.status, 200);
  const cookie = login.cookies[0]!.split(";")[0]!;
  h.state.statusResponse = async () => {
    h.state.auditHealthy = false;
    return snapshot;
  };
  const refused = await h.call("/remote/v1/summary", "GET", "", { cookie });
  assert.equal(refused.status, 503);
  assert.equal(refused.body, '{"error":"unavailable"}');
  h.state.auditHealthy = true;
  assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie })).status, 401);
});

test("limiter loss during C++ authorization blocks a pending login and records the loss once", async () => {
  const dir = mkdtempSync(join(tmpdir(), "dc24h-gateway-pending-limit-"));
  try {
    const path = join(dir, "limits.json");
    initializeRemoteRateLimitStore(path);
    const h = harness(true, true, openRemoteRateLimitStore(path, token));
    h.state.managementGate = async () => { chmodSync(path, 0o644); };
    const denied = await h.login();
    assert.equal(denied.status, 503);
    assert.deepEqual(denied.cookies, []);
    assert.ok(!h.events.includes("login_ok"));
    chmodSync(path, 0o600);
    assert.equal((await h.call("/remote/v1/challenge")).status, 503);
    assert.equal((await h.call("/remote/v1/challenge")).status, 503);
    assert.equal(h.events.filter(event => event === "rate_limiter_unavailable").length, 1);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("bad passwords, unknown accounts and lost API return generic refusals", async () => {
  for (const [actor, password] of [["7", "bad"], ["8", "correct"]]) {
    const h = harness();
    const refused = await h.login(actor, password);
    assert.equal(refused.status, 403);
    assert.equal(refused.body, '{"error":"login_refused"}');
    assert.equal(h.calls.includes("GET /api/v1/status"), false);
  }
  for (const code of [401, 403, 404, 503]) {
    const h = harness();
    h.state.loginFailure = code;
    const refused = await h.login();
    assert.equal(refused.status, code === 503 ? 503 : 403);
    assert.equal(refused.body, code === 503 ? '{"error":"unavailable"}' : '{"error":"login_refused"}');
    assert.deepEqual(h.events, [code === 503 ? "api_unavailable" : "login_refused"]);
  }
  const h = harness();
  h.state.managementFailure = 503;
  assert.equal((await h.login()).status, 503);
  assert.deepEqual(h.events, ["api_unavailable"], "grant revalidation reports its outage only once");
});

test("every protected read rechecks permissions and denies a revoked grant or reduced role", async () => {
  for (const revokedStatus of [0, 401, 403, 404]) {
    const h = harness();
    const login = await h.login();
    assert.equal(login.status, 200);
    const cookie = login.cookies[0]!.split(";")[0]!;
    assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie })).status, 200);
    assert.equal((await h.call("/remote/v1/summary", "GET", "", { cookie })).status, 200);
    const before = h.calls.filter((call) => call === "GET /api/v1/status").length;
    if (revokedStatus) h.state.managementFailure = revokedStatus;
    else h.state.allowed = false;
    const refused = await h.call("/remote/v1/summary", "GET", "", { cookie });
    assert.equal(refused.status, 403);
    assert.equal(refused.body, '{"error":"forbidden"}');
    assert.equal((await h.call("/remote/v1/session", "GET", "", { cookie })).status, 401);
    assert.equal(h.calls.filter((call) => call === "GET /api/v1/status").length, before);
    assert.ok(h.events.includes("session_revoked"));
  }
});

test("API outages deny session and summary reads without cached metrics", async () => {
  const h = harness();
  const login = await h.login();
  const cookie = login.cookies[0]!.split(";")[0]!;
  h.state.managementFailure = 503;
  for (const name of ["session", "summary"]) {
    const refused = await h.call("/remote/v1/" + name, "GET", "", { cookie });
    assert.equal(refused.status, 503);
    assert.equal(refused.body, '{"error":"unavailable"}');
  }
  assert.equal(h.calls.includes("GET /api/v1/status"), false);
  assert.ok(h.events.includes("api_unavailable"));
});

test("remote status strips private upstream fields and refuses malformed or unavailable statistics", async () => {
  const h = harness();
  const login = await h.login();
  const browserCookie = login.cookies[0]!.split(";")[0]!;
  const privateValue = "SECRET_IDENTITY_FROM_PRIVATE_API";
  const clean = { ...snapshot, server: { ...snapshot.server, version: "0.9.20-rc.1+build.38" } };
  h.state.statusResponse = async () => ({
    ...clean, secret: privateValue, audit_rows: [{ account: privateValue }],
    server: { ...clean.server, private_socket: privateValue },
    users: { ...clean.users, nick: privateValue, cid: privateValue, ip: privateValue },
    chat: { ...clean.chat, message: privateValue },
    dashboard: { malformed: privateValue }, monitoring: { secret: privateValue },
    configuration: { token: privateValue },
    search: { statistics: { queries_received: 8, results_received: 9, cid: privateValue }, configuration: { token: privateValue } },
    transfers: { statistics: { ctm_received: 10, rcm_received: 11, address: privateValue }, configuration: privateValue },
  });
  const safe = await h.call("/remote/v1/summary", "GET", "", { cookie: browserCookie });
  assert.equal(safe.status, 200);
  assert.deepEqual(JSON.parse(safe.body), {
    schema: 1, mode: "read-only",
    server: { version: "0.9.20-rc.1+build.38", running: true, uptime_seconds: 3661 },
    network: { active_connections: 7, accepted_connections: 48 },
    users: { online: 4, peak_online: 6 },
    chat: { received: 12, rejected: 2 },
    search: { queries: 8, results: 9 }, transfers: { ctm: 10, rcm: 11 },
  });
  assert.ok(!safe.body.includes(privateValue));

  for (const bad of [
    { ...clean, api_version: "v2" },
    { ...clean, chat: { ...clean.chat, received: Number.MAX_SAFE_INTEGER + 1 } },
    { ...clean, server: { ...clean.server, version: privateValue } },
    { ...clean, search: { statistics: { queries_received: "8", results_received: 9 } } },
    { ...clean, network: undefined },
  ]) {
    h.state.statusResponse = async () => bad;
    const denied = await h.call("/remote/v1/summary", "GET", "", { cookie: browserCookie });
    assert.equal(denied.status, 503);
    assert.equal(denied.body, '{"error":"unavailable"}');
    assert.ok(!denied.body.includes(privateValue));
  }
  h.state.statusResponse = async () => { throw new Error(privateValue); };
  const outage = await h.call("/remote/v1/summary", "GET", "", { cookie: browserCookie });
  assert.equal(outage.status, 503);
  assert.equal(outage.body, '{"error":"unavailable"}');
  h.state.statusResponse = async () => clean;
  assert.equal((await h.call("/remote/v1/summary", "GET", "", { cookie: browserCookie })).status, 200);
});

test("authenticated summary exposes only thresholded login/rate alerts after verified C++ observation", async () => {
  const h = harness(true, true);
  const login = await h.login();
  assert.equal(login.status, 200);
  const browserCookie = login.cookies[0]!.split(";")[0]!;
  h.state.statusResponse = async () => ({ ...snapshot,
    observation: { schema: 1, observed_unix_ms: Date.now() },
    network: { ...snapshot.network, security_rejected: 12345 },
  });
  const read = async () => {
    const response = await h.call("/remote/v1/summary", "GET", "", { cookie: browserCookie });
    assert.equal(response.status, 200);
    assert.ok(!response.body.includes("12345"), "raw transport counters must stay private");
    return JSON.parse(response.body) as { incidents: { state: string; alerts: Array<{ kind: string }> } };
  };
  assert.deepEqual((await read()).incidents.alerts, []);
  for (let i = 0; i < 5; i++) await h.login("7", "wrong");
  assert.deepEqual((await read()).incidents.alerts.map(a => a.kind), ["login_refusals"]);
  for (let i = 0; i < 4; i++) await h.login("7", "wrong");
  assert.deepEqual((await read()).incidents.alerts.map(a => a.kind),
    ["login_refusals", "rate_limit_refusals"]);
  assert.ok(h.events.includes("rate_limited"));
  h.state.auditHealthy = false;
  assert.equal((await h.call("/remote/v1/summary", "GET", "", { cookie: browserCookie })).status, 503);
});

test("legacy hub downgrade and failed source read invalidate aggregate timeline", async () => {
  const h = harness(true, true);
  const login = await h.login();
  assert.equal(login.status, 200);
  const cookie = login.cookies[0]!.split(";")[0]!;
  const observed = { ...snapshot, observation: { schema: 1, observed_unix_ms: Date.now() },
    network: { ...snapshot.network, security_rejected: 0 } };
  h.state.statusResponse = async () => observed;
  assert.equal((await h.call("/remote/v1/summary", "GET", "", { cookie })).status, 200);
  for (let n = 0; n < 5; n++) await h.login("7", "wrong");
  const withAlert = await h.call("/remote/v1/summary", "GET", "", { cookie });
  assert.equal(JSON.parse(withAlert.body).incidents.alerts.length, 1);

  h.state.statusResponse = async () => snapshot; // Older v1 has no trusted observation.
  const legacy = await h.call("/remote/v1/summary", "GET", "", { cookie });
  assert.equal(legacy.status, 200);
  assert.equal("incidents" in JSON.parse(legacy.body), false);

  h.state.statusResponse = async () => observed;
  const firstFresh = await h.call("/remote/v1/summary", "GET", "", { cookie });
  assert.deepEqual(JSON.parse(firstFresh.body).incidents.alerts, []);
  h.state.statusResponse = async () => { throw new Error("private upstream no longer reachable"); };
  assert.equal((await h.call("/remote/v1/summary", "GET", "", { cookie })).status, 503);
  h.state.statusResponse = async () => observed;
  const recovered = await h.call("/remote/v1/summary", "GET", "", { cookie });
  assert.deepEqual(JSON.parse(recovered.body).incidents.alerts, []);
});

test("fresh authenticated C++ reads distinguish retained incident history from post-restart live state", async () => {
  const dir = mkdtempSync(join(tmpdir(), "dc24h-incident-gateway-"));
  const path = join(dir, "incidents.json");
  try {
    initializeIncidentJournal(path);
    const first = harness(true, true, undefined, openIncidentJournal(path));
    const login = await first.login();
    const cookie = login.cookies[0]!.split(";")[0]!;
    first.state.statusResponse = async () => ({ ...snapshot,
      observation: { schema: 1, observed_unix_ms: Date.now() },
      network: { ...snapshot.network, security_rejected: 0, private_ip: "private-source" },
      private_actor: "private-actor",
    });
    assert.equal((await first.call("/remote/v1/summary", "GET", "", { cookie })).status, 200);
    for (let n = 0; n < 5; n++) await first.login("7", "wrong");
    const incident = await first.call("/remote/v1/summary", "GET", "", { cookie });
    assert.equal(incident.status, 200);
    assert.equal(JSON.parse(incident.body).incidents.retained.events[0].kind, "login_refusals");
    assert.ok(!incident.body.includes("private-source") && !incident.body.includes("private-actor"));

    const second = harness(true, true, undefined, openIncidentJournal(path));
    const fresh = await second.login();
    const secondCookie = fresh.cookies[0]!.split(";")[0]!;
    second.state.statusResponse = first.state.statusResponse;
    const afterRestart = await second.call("/remote/v1/summary", "GET", "", { cookie: secondCookie });
    assert.equal(afterRestart.status, 200);
    const projection = JSON.parse(afterRestart.body).incidents;
    assert.deepEqual(projection.events, [], "a new process has no witnessed live transition");
    assert.deepEqual(projection.retained.events.map((e: { kind: string }) => e.kind), ["login_refusals"]);
    second.state.statusResponse = async () => ({ ...snapshot,
      observation: { schema: 1, observed_unix_ms: Date.now() + 60_000 },
    });
    const future = await second.call("/remote/v1/summary", "GET", "", { cookie: secondCookie });
    assert.equal(future.status, 503);
    assert.ok(!future.body.includes("retained"), "future source timestamps cannot expose the journal");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
