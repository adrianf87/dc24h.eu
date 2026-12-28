import assert from "node:assert/strict";
import { mock, test } from "node:test";
import { aggregateObservability } from "../server/remote-observability.ts";
import type { RemoteStatusProjection } from "../src/lib/status.ts";

const sample = (running: boolean, rejects: number, verified = true): RemoteStatusProjection => ({
  ...(verified ? { observation: { schema: 1, source_age_ms: 20 } } : {}),
  server: { version: "0.9.20-rc.1+build.38", running, uptime_seconds: 30 },
  network: { active_connections: 3, accepted_connections: 7, security_rejected: rejects },
  users: { online: 2, peak_online: 3 }, chat: { received: 4, rejected: 0 },
});

test("redacted incident timeline only exposes bounded fixed enums after verified samples", () => {
  let at = 10_000;
  const monitor = aggregateObservability(() => at);
  monitor.observe(sample(true, 0, false));
  assert.deepEqual(monitor.read(), { schema: 1, state: "unknown", events: [], alerts: [] });
  monitor.observe(sample(true, 0));
  at += 1000; monitor.observe(sample(false, 0));
  assert.deepEqual(monitor.read().events, [{ kind: "hub_stopped", age_seconds: 0 }]);
  for (let i = 0; i < 30; i++) { at += 1000; monitor.observe(sample(i % 2 === 0, 0)); }
  assert.equal(monitor.read().events.length, 12);
  for (const event of monitor.read().events) {
    assert.deepEqual(Object.keys(event).sort(), ["age_seconds", "kind"]);
  }
  assert.ok(!JSON.stringify(monitor.read()).includes("127.0.0.1"));
  at += 600_001;
  assert.deepEqual(monitor.read().events, [], "an old timeline cannot look like current status");
});

test("transport failure alerts are thresholded, cooldown-limited, and reset on clock reversal", () => {
  let at = 100_000;
  const monitor = aggregateObservability(() => at);
  monitor.observe(sample(true, 0));
  at += 1000; monitor.observe(sample(true, 4));
  assert.equal(monitor.read().alerts.length, 0);
  at += 1000; monitor.observe(sample(true, 9));
  assert.equal(monitor.read().alerts.length, 1);
  at += 1000; monitor.observe(sample(true, 100));
  assert.equal(monitor.read().alerts.length, 1, "cooldown prevents an alert storm");
  at += 30_000; monitor.observe(sample(true, 100));
  at += 30_000; monitor.observe(sample(true, 110));
  assert.equal(monitor.read().alerts.length, 2);
  at -= 80_000;
  assert.equal(monitor.read().state, "unknown");
  assert.deepEqual(monitor.read().alerts, []);
});

test("authentication and rate-limit aggregates stay de-identified, thresholded and independent", () => {
  let at = 10_000;
  const monitor = aggregateObservability(() => at);
  for (let i = 0; i < 10; i++) monitor.observeAudit("login_refused");
  assert.deepEqual(monitor.read().alerts, [], "unverified status never exposes an incident");
  monitor.observe(sample(true, 0));
  for (let i = 0; i < 4; i++) monitor.observeAudit("login_refused");
  assert.deepEqual(monitor.read().alerts, []);
  monitor.observeAudit("mfa_refused");
  assert.deepEqual(monitor.read().alerts, [{ kind: "login_refusals", age_seconds: 0 }]);
  for (let i = 0; i < 20; i++) monitor.observeAudit("passkey_login_refused");
  assert.equal(monitor.read().alerts.length, 1, "one alert per cooldown");
  for (let i = 0; i < 5; i++) monitor.observeAudit("rate_limited");
  assert.deepEqual(monitor.read().alerts.map(a => a.kind), ["login_refusals", "rate_limit_refusals"]);
  assert.deepEqual(Object.keys(monitor.read().events.at(-1)!).sort(), ["age_seconds", "kind"]);
  assert.ok(!JSON.stringify(monitor.read()).includes("actor"));
  at += 30_000; monitor.observe(sample(true, 0));
  at += 31_000; monitor.observe(sample(true, 0));
  for (let i = 0; i < 5; i++) monitor.observeAudit("rate_limited");
  assert.equal(monitor.read().alerts.filter(a => a.kind === "rate_limit_refusals").length, 2);
  monitor.auditLost();
  assert.deepEqual(monitor.read(), { schema: 1, state: "unknown", events: [], alerts: [] });
});

test("verified timeline expires after 45 seconds without new source samples", () => {
  let at = 1_000;
  const monitor = aggregateObservability(() => at);
  monitor.observe(sample(true, 1));
  at += 1_000; monitor.observe(sample(false, 1));
  at += 44_979;
  assert.equal(monitor.read().state, "observed");
  at += 1; // The sample was already 20 ms old at receipt.
  assert.deepEqual(monitor.read(), { schema: 1, state: "unknown", events: [], alerts: [] });
  for (let n = 0; n < 20; n++) monitor.observeAudit("login_refused");
  assert.deepEqual(monitor.read().alerts, [], "stale audit signals cannot fabricate freshness");
  monitor.observe(sample(true, 2));
  assert.deepEqual(monitor.read().events, [], "first new generation sample is only a baseline");
});

test("an aged source cannot contribute to audit history or be joined to a new sample after expiry", () => {
  let at = 10_000;
  const append = mock.fn();
  const monitor = aggregateObservability(() => at, {
    append, read: () => ({ state: "available", events: [] }), unavailable: () => {},
  });
  const oldSample = { ...sample(true, 0), observation: { schema: 1 as const, source_age_ms: 10_000 } };
  monitor.observe(oldSample);
  at += 35_000;
  for (let n = 0; n < 5; n++) monitor.observeAudit("login_refused");
  assert.equal(append.mock.callCount(), 0, "audit must not append a retained incident for a stale source");

  monitor.observe(oldSample);
  at += 35_000;
  monitor.observe(sample(false, 10));
  assert.equal(monitor.read().state, "observed");
  assert.deepEqual(monitor.read().events, [], "new sample must establish a new baseline after expiry");
});

test("an older response arriving late cannot reset newer observations or create incidents", () => {
  let at = 10_000;
  const append = mock.fn();
  const monitor = aggregateObservability(() => at, {
    append, read: () => ({ state: "available", events: [] }), unavailable: () => {},
  });
  monitor.observe(sample(true, 0));
  at += 1000;
  monitor.observe(sample(true, 5));

  at += 1000;
  monitor.observe({ ...sample(false, 0), observation: { schema: 1, source_age_ms: 1500 } });
  assert.deepEqual(monitor.read().events, [{ kind: "transport_refusals", age_seconds: 1 }]);

  at += 1000;
  monitor.observe(sample(true, 6));
  assert.deepEqual(monitor.read().events, [{ kind: "transport_refusals", age_seconds: 2 }]);
  assert.equal(append.mock.callCount(), 1);
});

test("legacy downgrade, malformed sample, unavailable source and counter reset drop old alerts", () => {
  let at = 30_000;
  const monitor = aggregateObservability(() => at);
  monitor.observe(sample(true, 1));
  at += 1_000; monitor.observe(sample(true, 10));
  assert.equal(monitor.read().alerts.length, 1);

  monitor.observe(sample(true, 10, false));
  assert.deepEqual(monitor.read(), { schema: 1, state: "unknown", events: [], alerts: [] });

  monitor.observe(sample(true, 10));
  at += 1_000; monitor.observe(sample(true, 20));
  assert.equal(monitor.read().alerts.length, 1);
  monitor.observe(sample(false, 0));
  assert.deepEqual(monitor.read().events, [], "reset counters must not join generations");

  monitor.observe({ ...sample(true, 10), observation: { schema: 1, source_age_ms: 10_001 } });
  assert.equal(monitor.read().state, "unknown");
  monitor.observe(sample(true, 10));
  monitor.sourceUnavailable();
  assert.equal(monitor.read().state, "unknown");
});

test("hub uptime reversal and monotonic reversal cannot fabricate a transition", () => {
  let at = 80_000;
  const monitor = aggregateObservability(() => at);
  monitor.observe({ ...sample(true, 2), server: { ...sample(true, 2).server, uptime_seconds: 100 } });
  at += 1_000;
  monitor.observe({ ...sample(false, 2), server: { ...sample(false, 2).server, uptime_seconds: 1 } });
  assert.deepEqual(monitor.read().events, [], "new hub uptime generation is not a confirmed stop");
  at -= 2_000;
  monitor.observeAudit("login_refused");
  assert.equal(monitor.read().state, "unknown");
});

test("clock reversal after audit events clears future-dated incident alerts", () => {
  let at = 10_000;
  const monitor = aggregateObservability(() => at);
  monitor.observe(sample(true, 0));
  at = 12_000;
  for (let n = 0; n < 5; n++) monitor.observeAudit("login_refused");
  assert.equal(monitor.read().alerts.length, 1);
  // Older code compared the clock only to the source sample at 10 seconds,
  // overlooking newer audit events and producing negative event ages.
  at = 11_000;
  assert.deepEqual(monitor.read(), { schema: 1, state: "unknown", events: [], alerts: [] });
  monitor.observe(sample(true, 0));
  assert.deepEqual(monitor.read().alerts, [], "a reversed audit window cannot join a fresh source");
});

test("real performance.now fractional milliseconds are valid monotonic receipts", () => {
  let at = 100.125;
  const monitor = aggregateObservability(() => at);
  monitor.observe(sample(true, 0));
  at += 5.375;
  monitor.observe(sample(false, 0));
  assert.deepEqual(monitor.read().events, [{ kind: "hub_stopped", age_seconds: 0 }]);
});
