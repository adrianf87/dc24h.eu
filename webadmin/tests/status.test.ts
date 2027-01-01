import assert from "node:assert/strict";
import { test } from "node:test";
import { parseSnapshot, parseRemoteSummary, duration, UnsupportedStatusContract } from "../src/lib/status.ts";
import { parseRemoteSummaryResponse } from "../src/lib/remote-status.ts";
import { ROLE_KEYS } from "../src/lib/roles.ts";
import { parseUserCapacityUsage, parseUserLimits, previewUserLimit } from "../src/lib/user-limits.ts";
import { chatConfiguration, snapshot } from "./fixtures.ts";
test("accepts the C++ status contract and strips unrecognized fields", () => {
  assert.deepEqual(
    parseSnapshot({
      ...snapshot,
      secret: "never-forward",
      server: { ...snapshot.server, private_path: "never-forward" },
      users: { ...snapshot.users, cid: "never-forward" },
      network: { ...snapshot.network, peer_ip: "never-forward" },
      chat: { ...snapshot.chat, text: "never-forward", sid: "never-forward" },
    }),
    snapshot,
  );
  assert.equal(duration(3661), "1h 1m");
  assert.equal(duration(86400), "1d 0h");
  assert.equal(duration(0), "0s");
  assert.match(duration(90000, "pl-PL"), /^1.*d.*1.*godz/u);
});
test("the local panel can read MariaDB reachability from new hub versions", () => {
  assert.deepEqual(parseSnapshot({ ...snapshot, database: { enabled: true } }).database, { enabled: true });
  for (const reachable of [true, false]) {
    const database = { enabled: true, reachable, checked_unix_ms: 1780000000000 };
    const candidate = { ...snapshot, database: { ...database, private_path: "never-forward" } };
    assert.deepEqual(parseSnapshot(candidate).database, database);
    assert.deepEqual(parseRemoteSummary(candidate), parseRemoteSummary(snapshot));
  }
  assert.throws(() => parseSnapshot({ ...snapshot, database: { enabled: true, reachable: "false" } }));
  assert.throws(() => parseSnapshot({ ...snapshot, database: { enabled: true, checked_unix_ms: 1 } }));
  assert.throws(() => parseSnapshot({ ...snapshot, database: {
    enabled: true, reachable: true, checked_unix_ms: Number.MAX_SAFE_INTEGER,
  } }));
});
test("database worker observations are independent, optional and private to the admin status", () => {
  const checked = 1_780_000_000_000;
  const banScheduler = { healthy: false, checked_unix_ms: checked, last_success_unix_ms: checked + 1000 };
  const accountRefresh = { healthy: false, checked_unix_ms: checked };
  const database = {
    enabled: true, reachable: true, checked_unix_ms: checked,
    ban_scheduler: banScheduler, account_refresh: accountRefresh,
  };
  const candidate = {
    ...snapshot, database: { ...database, ban_scheduler: { ...banScheduler, extra: "private" } },
  };
  assert.deepEqual(parseSnapshot(candidate).database, database);
  assert.deepEqual(parseSnapshot(parseSnapshot(candidate)).database, database);
  assert.deepEqual(parseRemoteSummary(candidate), parseRemoteSummary(snapshot));
  assert.deepEqual(parseSnapshot({
    ...candidate, database: { enabled: true, account_refresh: accountRefresh },
  }).database, { enabled: true, account_refresh: accountRefresh });
  for (const invalid of [
    null, { healthy: "true", checked_unix_ms: checked },
    { healthy: true, checked_unix_ms: -1 }, { healthy: false, checked_unix_ms: 0.1 },
    { healthy: false, checked_unix_ms: checked, last_success_unix_ms: Number.MAX_SAFE_INTEGER },
  ]) assert.throws(() => parseSnapshot({ ...candidate, database: { ...database, account_refresh: invalid } }));
  assert.throws(() => parseSnapshot({ ...candidate, database: { enabled: false, account_refresh: accountRefresh } }));
});
test("ban scheduler contention can be reported before a completed poll", () => {
  const checked = 1_780_000_000_000;
  const database = { enabled: true, reachable: true, checked_unix_ms: checked,
    ban_scheduler_blocked_since_unix_ms: checked - 1000 };
  const candidate = { ...snapshot, database };
  assert.deepEqual(parseSnapshot(candidate).database, database);
  const measured = { ...database, ban_scheduler_blocked_for_ms: 3050 };
  assert.deepEqual(parseSnapshot({ ...snapshot, database: measured }).database, measured);
  for (const invalid of [-1, 0.1, "3050"]) {
    assert.throws(() => parseSnapshot({ ...snapshot, database: { ...measured, ban_scheduler_blocked_for_ms: invalid } }));
  }
  assert.throws(() => parseSnapshot({ ...snapshot, database: { ...measured, ban_scheduler_blocked_since_unix_ms: undefined } }));
  assert.deepEqual(parseRemoteSummary(candidate), parseRemoteSummary(snapshot));
  assert.throws(() => parseSnapshot({ ...snapshot,
    database: { ...database, ban_scheduler_blocked_since_unix_ms: -1 } }));
  assert.throws(() => parseSnapshot({ ...snapshot,
    database: { ...database, enabled: false, reachable: undefined, checked_unix_ms: undefined } }));
});
test("the status projection preserves effective chat limits and strips message content", () => {
  const candidate = { ...snapshot, chat_configuration: {
    ...chatConfiguration,
    welcome_message: "private fixture",
    motd: "private fixture",
    anti_flood: { ...chatConfiguration.anti_flood, peer: "private fixture" },
  } };
  const projected = parseSnapshot(candidate);
  assert.deepEqual(projected.chat_configuration, chatConfiguration);
  assert.deepEqual(parseSnapshot(projected), projected);
  assert.deepEqual(parseRemoteSummary(candidate), parseRemoteSummary(snapshot));
  assert.equal(parseSnapshot(snapshot).chat_configuration, undefined);
  assert.equal(parseSnapshot({ ...snapshot, chat_configuration: { ...chatConfiguration, anti_flood: null } })
    .chat_configuration?.anti_flood, null);
  for (const invalid of [
    { max_text_bytes: 0 }, { max_text_bytes: 16385 }, { private_enabled: "off" }, { welcome_enabled: undefined },
    { anti_flood: undefined }, { anti_flood: [] },
    { anti_flood: { ...chatConfiguration.anti_flood, message_burst: 1_000_001 } },
    { anti_flood: { ...chatConfiguration.anti_flood, max_bytes_per_second: 16_777_217 } },
    { anti_flood: { ...chatConfiguration.anti_flood, byte_burst: 16383 } },
  ]) assert.throws(() => parseSnapshot({ ...snapshot, chat_configuration: { ...chatConfiguration, ...invalid } }));
});
test("the local adapter measures source age with the server clock", () => {
  const observation = { schema: 1, observed_unix_ms: 12_000 };
  const candidate = { ...snapshot, observation: { ...observation, source_age_ms: 0, private_path: "never-forward" } };
  const projected = parseSnapshot(candidate, 30_000);
  assert.deepEqual(projected.observation, { ...observation, source_age_ms: 18_000 });
  assert.deepEqual(parseSnapshot(projected), projected);
  assert.equal(parseSnapshot(snapshot, 30_000).observation, undefined);
  assert.deepEqual(parseSnapshot(candidate, 11_900).observation, { ...observation, source_age_ms: 0 });
  assert.throws(() => parseSnapshot(candidate, 11_899));
  assert.throws(() => parseSnapshot({ ...snapshot, observation: { ...observation, source_age_ms: -1 } }));
  assert.throws(() => parseSnapshot({ ...snapshot, observation: { ...observation, source_age_ms: "1" } }));
});
test("the adapters use the hub's monotonic age when the wall clock changes", () => {
  const observation = { schema: 1, observed_unix_ms: 60_000 };
  const sample = { ...snapshot, observation, observation_age_ms: 125 };
  for (const receipt of [30_000, 120_000]) {
    assert.deepEqual(parseSnapshot(sample, receipt).observation, { ...observation, source_age_ms: 125 });
    assert.deepEqual(parseRemoteSummary(sample, receipt).observation, { schema: 1, source_age_ms: 125 });
  }
  for (const invalid of [-1, 0.5, "125", null]) {
    const malformed = { ...sample, observation_age_ms: invalid };
    assert.throws(() => parseSnapshot(malformed, 60_125));
    assert.throws(() => parseRemoteSummary(malformed, 60_125));
  }
  const old = { ...sample, observation_age_ms: 15_000 };
  assert.equal(parseSnapshot(old, 60_125).observation?.source_age_ms, 15_000);
  assert.throws(() => parseRemoteSummary(old, 60_125));
});
test("the local adapter carries the reactor's elapsed time across normalization", () => {
  const observation = { schema: 1, observed_unix_ms: 60_000 };
  const raw = { ...snapshot, observation, observation_uptime_ms: 0, observation_age_ms: 125 };
  const local = parseSnapshot(raw, 30_000);
  assert.deepEqual(local.observation, { ...observation, uptime_ms: 0, source_age_ms: 125 });
  assert.deepEqual(parseSnapshot(JSON.parse(JSON.stringify(local))), local);
  assert.deepEqual(parseRemoteSummary(raw, 30_000).observation, { schema: 1, source_age_ms: 125 });
  for (const invalid of [-1, 0.5, "125", null, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => parseSnapshot({ ...raw, observation_uptime_ms: invalid }));
    assert.throws(() => parseSnapshot({ ...raw, observation_uptime_ms: undefined,
      observation: { ...observation, uptime_ms: invalid } }));
  }
});
test("the hub instance ID survives local normalization and stays out of the remote projection", () => {
  const instance_id = "0123456789abcdef0123456789abcdef";
  const raw = { ...snapshot, server: { ...snapshot.server, instance_id } };
  const local = parseSnapshot(raw, 30_000);
  assert.equal(local.server.instance_id, instance_id);
  assert.deepEqual(parseSnapshot(JSON.parse(JSON.stringify(local))), local);
  assert.equal(parseSnapshot(snapshot).server.instance_id, undefined);
  assert.deepEqual(parseRemoteSummary(raw), parseRemoteSummary(snapshot));

  for (const invalid of [null, 1, "", instance_id.slice(1), instance_id.toUpperCase(), `${instance_id}\n`]) {
    const malformed = { ...snapshot, server: { ...snapshot.server, instance_id: invalid } };
    assert.throws(() => parseSnapshot(malformed));
    assert.deepEqual(parseRemoteSummary(malformed), parseRemoteSummary(snapshot));
  }
});
test("status requires the dc24h product ID, brand and API version on both paths", () => {
  assert.throws(() => parseSnapshot({ ...snapshot, api_version: "v2" }), UnsupportedStatusContract);
  assert.equal(parseSnapshot(snapshot).server.name, "dc24h.eu");
  assert.equal(parseSnapshot(snapshot).server.product_id, "dc24h");
  assert.equal(parseRemoteSummary(snapshot).server.version, "0.9.20-rc.2+build.96");

  for (const name of ["dc24h.eu-twilight", "dc24h.eu-high-starter", "foreign.example", "", null, undefined]) {
    const candidate = { ...snapshot, server: { ...snapshot.server, name } };
    assert.throws(() => parseSnapshot(candidate), `local accepted ${String(name)}`);
    assert.throws(() => parseRemoteSummary(candidate), `remote accepted ${String(name)}`);
  }

  for (const product_id of [undefined, null, "high-starter", "dc24h-twilight", "DC24H"]) {
    // High Starter used the canonical display name but lacked this identifier.
    const candidate = { ...snapshot, server: { ...snapshot.server, product_id } };
    assert.throws(() => parseSnapshot(candidate), `local accepted ${String(product_id)}`);
    assert.throws(() => parseRemoteSummary(candidate), `remote accepted ${String(product_id)}`);
  }
});
test("accepts bounded alpha, beta, RC and stable product versions with API v1", () => {
  for (const version of ["0.9.20-rc.1+build.30", "0.9.20-rc.1+build.31", "alpha-0.1.10", "beta-0.9.20", "beta-0.9", "1.2.3"]) {
    const candidate = { ...snapshot, server: { ...snapshot.server, version } };
    assert.equal(parseSnapshot(candidate).server.version, version);
    assert.equal(parseRemoteSummary(candidate).server.version, version);
  }
  for (const version of ["0.9.20-rc.1+build.38<script>", "0.9.20-rc.0+build.3", "0.9.20-rc.1+build.0", "0.9.20-rc.1+build.38.4"]) {
    const candidate = { ...snapshot, server: { ...snapshot.server, version } };
    assert.throws(() => parseSnapshot(candidate));
    assert.throws(() => parseRemoteSummary(candidate));
  }
});
test("the public hub name is independent of the software identity", () => {
  const server = { ...snapshot.server, hub_name: "Polska Północ", hub_name_editable: true };
  assert.deepEqual(parseSnapshot({ ...snapshot, server }).server, server);
  for (const hub_name of ["", "Polska\nEurope", "Po\u200blska", "ą".repeat(33), "\u0301Polska"]) {
    assert.throws(() => parseSnapshot({ ...snapshot, server: { ...server, hub_name } }));
  }
});
test("profile status preserves the native bot nickname range and requires NFC ADC parameters", () => {
  const server = { ...snapshot.server, hub_description: "Północ", hub_topic: "\u0301Rozmowy",
    bot_nickname: "Ż".repeat(128), bot_description: "Pomoc" };
  assert.deepEqual(parseSnapshot({ ...snapshot, server }).server, server);
  for (const invalid of [{ hub_description: "\u0301Opis" }, { bot_nickname: "\u0301Pomoc" },
    { bot_description: "\u0301Pomoc" }, { bot_nickname: `${server.bot_nickname}x` }]) {
    assert.throws(() => parseSnapshot({ ...snapshot, server: { ...server, ...invalid } }));
  }
});
test("local status preserves reservations above a newly lowered limit", () => {
  const zero = { total: "0", last_minute: "0" };
  const denials = { connections: zero, sessions: zero, global: { total: "18446744073709551615", last_minute: "42" },
    role_changes: zero, pending_logins: { total: "9", last_minute: "2" }, tls_handshakes: zero,
    roles: Object.fromEntries(ROLE_KEYS.map(role => [role, zero])) };
  const capacity = {
    sessions: { maximum: 6, reserved: 3, available: 3 },
    global: { maximum: 2, reserved: 3, available: 0 },
    roles: Object.fromEntries(ROLE_KEYS.map(role =>
      [role, { maximum: role === "guest" ? 1 : 2, reserved: role === "guest" ? 3 : 0, available: 0 }])),
    denials, applied_revision: "12",
    pressure: { threshold_percent: 90, sessions_seconds: "20", global_seconds: "14" },
    transports: { adc: 2, adcs: 1 },
    negotiation: {
      pending_logins: { maximum: 3, reserved: 2, available: 1 },
      tls_handshakes: { maximum: 2, reserved: 1, available: 1 },
    },
    admission: { paused: "descriptors", descriptor_limit: "4096", descriptor_pauses: "9", resource_pauses: "0" },
  };
  const server = { ...snapshot.server, user_limit_overrides: { guest: 0, global: 5 }, user_limit_revision: "13" };
  const status = { ...snapshot, server, user_capacity: capacity };
  const parsed = parseSnapshot(status);
  assert.deepEqual(parsed.user_capacity, capacity);
  assert.deepEqual(parsed.users, snapshot.users);
  assert.deepEqual(parsed.server.user_limit_overrides, { global: 5, guest: 0 });
  assert.equal(parsed.server.user_limit_revision, "13");
  assert.deepEqual(parseRemoteSummary(status), parseRemoteSummary(snapshot));
  assert.throws(() => parseSnapshot({ ...status, user_capacity: {
    ...capacity, denials: { ...denials, global: { total: "41", last_minute: "42" } },
  } }), /Invalid capacity denial counter/);
  assert.throws(() => parseSnapshot({ ...status, user_capacity: {
    ...capacity, roles: { ...capacity.roles, owner: { maximum: 2, reserved: 0, available: 2 } },
  } }), /Invalid user slot availability/);
  assert.throws(() => parseSnapshot({ ...status, user_capacity: {
    ...capacity, transports: { adc: 3, adcs: 1 },
  } }), /Invalid session transport counts/);
  assert.throws(() => parseSnapshot({ ...status, user_capacity: {
    ...capacity, negotiation: { pending_logins: { maximum: 4, reserved: 4, available: 0 } },
  } }), /Invalid pending login capacity/);
  assert.throws(() => parseSnapshot({ ...status, user_capacity: {
    ...capacity, negotiation: { ...capacity.negotiation, tls_handshakes: { maximum: 2, reserved: 2, available: 0 } },
  } }), /Invalid TLS handshake capacity/);
  for (const admission of [
    { ...capacity.admission, paused: "unexpected" },
    { ...capacity.admission, descriptor_pauses: -1 },
    { ...capacity.admission, descriptor_limit: "18446744073709551616" },
  ]) {
    assert.throws(() => parseSnapshot({ ...status, user_capacity: { ...capacity, admission } }), /Invalid listening capacity/);
  }
});
test("the user limit preview applies the startup ceiling, shared headroom and role reset", () => {
  const capacity = parseUserCapacityUsage({
    sessions: { maximum: 100, reserved: 75, available: 25 },
    global: { maximum: 70, reserved: 60, available: 10 },
    roles: Object.fromEntries(ROLE_KEYS.map(role => [role, { maximum: 70, reserved: role === "guest" ? 60 : 0, available: 10 }])),
  });
  const defaults = parseUserLimits({ global: 70, ...Object.fromEntries(ROLE_KEYS.map(role => [role, 0])) });
  const configuration = { defaults, global_cli_ceiling: true };
  assert.deepEqual(previewUserLimit("global", 90, defaults, configuration, capacity),
    { maximum: 70, available: 10, belowReservations: false, ceiling: "cli" });
  assert.deepEqual(previewUserLimit("global", 120, defaults, { ...configuration, global_cli_ceiling: false }, capacity),
    { maximum: 100, available: 40, belowReservations: false, ceiling: "sessions" });
  assert.deepEqual(previewUserLimit("guest", 40, defaults, configuration, capacity),
    { maximum: 40, available: 0, belowReservations: true, ceiling: false });
  assert.deepEqual(previewUserLimit("guest", configuration.defaults.guest, defaults, configuration, capacity),
    { maximum: 70, available: 10, belowReservations: false, ceiling: false });
});
test("local and remote WebAdmin reject the pre-rebrand hub at the same software version", () => {
  const { version, core_running, uptime_seconds } = snapshot.server;
  const twilight = {
    ...snapshot,
    server: { name: "dc24h.eu-twilight", version, core_running, uptime_seconds },
  };
  assert.throws(() => parseSnapshot(twilight), /Invalid API schema/);
  assert.throws(() => parseRemoteSummary(twilight), /Invalid remote status schema/);
});
test("rejects incompatible schema, absent counters and imprecise or unsafe numbers", () => {
  for (const input of [
    null,
    [],
    {},
    { ...snapshot, api_version: "v2" },
    { ...snapshot, server: { ...snapshot.server, version: "<script>" } },
    { ...snapshot, database: { enabled: 1 } },
    ...[
      -1,
      NaN,
      Infinity,
      1.5,
      Number.MAX_SAFE_INTEGER + 1,
      "7",
      undefined,
    ].map((active_connections) => ({
      ...snapshot,
      network: { ...snapshot.network, active_connections },
    })),
  ]) {
    assert.throws(() => parseSnapshot(input));
  }
});

test("validates every new statistics counter without fabricating absent values", () => {
  for (const group of ["network", "users", "chat"] as const) {
    for (const field of Object.keys(snapshot[group])) {
      for (const value of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1, undefined, "0"]) {
        assert.throws(() => parseSnapshot({
          ...snapshot, [group]: { ...snapshot[group], [field]: value },
        }));
      }
    }
  }
  assert.throws(() => parseSnapshot({ ...snapshot, users: undefined }));
});

test("search extension is allowlisted and older snapshots remain compatible", async () => {
  const { searchSnapshot } = await import("./fixtures.ts");
  const parsed = parseSnapshot({ ...snapshot, search: { ...searchSnapshot,
    token: "SearchPrivate", statistics: { ...searchSnapshot.statistics, filename: "SearchPrivate" },
    configuration: { ...searchSnapshot.configuration, credential: "SearchPrivate" } } });
  assert.deepEqual(parsed.search, searchSnapshot);
  assert.ok(!JSON.stringify(parsed).includes("SearchPrivate"));
  assert.equal(parseSnapshot(snapshot).search, undefined);
});
test("search counters and settings reject malformed or unsafe values", async () => {
  const { searchSnapshot } = await import("./fixtures.ts");
  for (const key of Object.keys(searchSnapshot.statistics)) {
    for (const value of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1, undefined, "0"]) {
      assert.throws(() => parseSnapshot({ ...snapshot, search: { ...searchSnapshot, statistics: { ...searchSnapshot.statistics, [key]: value } } }));
    }
  }
  for (const change of [{ queries_enabled: "true" }, { max_active_searches: 0 }, { max_active_searches: 1, max_active_per_user: 2 },
    { search_lifetime_seconds: 3601 }, { query_byte_burst: 16383 }, { result_rate: 1000001 }, { result_byte_rate: 0 }]) {
    assert.throws(() => parseSnapshot({ ...snapshot, search: { ...searchSnapshot, configuration: { ...searchSnapshot.configuration, ...change } } }));
  }
  for (const value of [null, {}, { statistics: searchSnapshot.statistics }]) assert.throws(() => parseSnapshot({ ...snapshot, search: value }));
});

const monitoring = {
  available: true,
  cpu_user_ms: "1024",
  cpu_system_ms: "256",
  cpu_window_ms: "1000",
  cpu_delta_ms: "40",
  rss_bytes: "1048576",
  sessions_accepted: "1",
  sessions_negotiating: "0",
  sessions_identified: "2",
  sessions_ready: "4",
  sessions_closing: "0",
  sessions_closed: "0",
  sessions_created: "9",
  sessions_completed: "3",
  login_samples: "5",
  login_last_ms: "40",
  login_max_ms: "250",
  reactor_samples: "8",
  reactor_last_ms: "1",
  reactor_max_ms: "12",
};

test("monitoring sample is optional, allowlisted and decimal", () => {
  assert.equal(parseSnapshot(snapshot).monitoring, undefined);
  const parsed = parseSnapshot({ ...snapshot, monitoring: { ...monitoring, cmdline: "/secret" } });
  assert.deepEqual(parsed.monitoring, monitoring);
  assert.ok(!JSON.stringify(parsed).includes("/secret"));
  for (const value of [null, {}, { ...monitoring, available: "yes" }, { ...monitoring, rss_bytes: "01" }, { ...monitoring, cpu_user_ms: "-1" }]) {
    assert.throws(() => parseSnapshot({ ...snapshot, monitoring: value }));
  }
});

test("remote status projection includes only reviewed aggregate counters", () => {
  const minimal = {
    api_version: "v1", server: snapshot.server,
    network: { active_connections: 7, accepted_connections: 48 },
    users: { online: 4, peak_online: 6 },
    chat: { received: 12, rejected: 2 },
  };
  const expected = {
    server: { version: snapshot.server.version, running: true, uptime_seconds: 3661 },
    network: { active_connections: 7, accepted_connections: 48 },
    users: { online: 4, peak_online: 6 },
    chat: { received: 12, rejected: 2 },
  };
  assert.deepEqual(parseRemoteSummary(minimal), expected);
  const malicious = {
    ...minimal, secret: "SECRET_TOKEN", audit: [{ cid: "PRIVATE_CID" }],
    private_blob: "DO_NOT_FORWARD".repeat(4000),
    server: { ...minimal.server, private_path: "/private/api.sock" },
    network: { ...minimal.network, ip: "192.0.2.1" },
    users: { ...minimal.users, nick: "PRIVATE_NICK" },
    chat: { ...minimal.chat, text: "PRIVATE_MESSAGE" },
    configuration: { token: "SECRET_TOKEN", database: null },
    dashboard: { account: "PRIVATE_ACCOUNT" }, monitoring: { credentials: "SECRET_TOKEN" },
    search: { statistics: { queries_received: 9, results_received: 11, cid: "PRIVATE_CID" }, configuration: "changed-upstream-format" },
    transfers: { statistics: { ctm_received: 13, rcm_received: 17, ip: "192.0.2.1" }, configuration: { token: "SECRET_TOKEN" } },
  };
  const sanitized = parseRemoteSummary(malicious);
  assert.deepEqual(sanitized, { ...expected, search: { queries: 9, results: 11 }, transfers: { ctm: 13, rcm: 17 } });
  for (const needle of ["SECRET_TOKEN", "PRIVATE_CID", "PRIVATE_ACCOUNT", "PRIVATE_NICK", "PRIVATE_MESSAGE", "/private/api.sock", "192.0.2.1", "DO_NOT_FORWARD"]) {
    assert.ok(!JSON.stringify(sanitized).includes(needle), needle);
  }
});

test("C++ observation schema verifies bounded source age and degrades old v1 to unknown", () => {
  const sample = { api_version: "v1", server: snapshot.server,
    network: { active_connections: 1, accepted_connections: 2 },
    users: { online: 1, peak_online: 2 }, chat: { received: 1, rejected: 0 } };
  assert.equal(parseRemoteSummary(sample, 1_800_000).observation, undefined,
    "unversioned v1 must not receive a fabricated source timestamp");
  assert.deepEqual(parseRemoteSummary({ ...sample, observation: {
    schema: 1, observed_unix_ms: 1_799_200,
  } }, 1_800_000).observation, { schema: 1, source_age_ms: 800 });
  assert.deepEqual(parseRemoteSummary({ ...sample, observation: {
    schema: 1, observed_unix_ms: 1_800_100,
  } }, 1_800_000).observation, { schema: 1, source_age_ms: 0 });
  assert.deepEqual(parseRemoteSummary({ ...sample, observation: {
    schema: 1, observed_unix_ms: 1_790_000,
  } }, 1_800_000).observation, { schema: 1, source_age_ms: 10_000 });
  for (const invalid of [
    null, { schema: 2, observed_unix_ms: 1_799_200 },
    { schema: 1, observed_unix_ms: 1_800_101 },
    { schema: 1, observed_unix_ms: 1_789_999 },
    { schema: 1, observed_unix_ms: 1_799_200.5 },
    { schema: 1, observed_unix_ms: 1_799_200, secret: "do-not-echo" },
  ]) assert.throws(() => parseRemoteSummary({ ...sample, observation: invalid }, 1_800_000));
});

test("remote status rejects malformed mandatory aggregates and optional public counters", () => {
  const good = { ...snapshot, server: { ...snapshot.server, version: "0.9.20-rc.1+build.38" } };
  for (const corrupt of [
    null, [], {}, { ...good, api_version: "v2" }, { ...good, server: undefined },
    { ...good, server: { ...good.server, version: "<script>" } },
    { ...good, server: { ...good.server, core_running: "yes" } },
    { ...good, network: undefined }, { ...good, users: null },
    { ...good, search: null }, { ...good, search: { statistics: { queries_received: 1 } } },
    { ...good, transfers: { statistics: { ctm_received: 1, rcm_received: "2" } } },
  ]) assert.throws(() => parseRemoteSummary(corrupt));
  for (const part of ["network", "users", "chat"] as const) {
    const field = part === "network" ? "active_connections" : part === "users" ? "online" : "received";
    for (const value of [null, -1, 1.2, "2", NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, undefined]) {
      assert.throws(() => parseRemoteSummary({ ...good, [part]: { ...good[part], [field]: value } }));
    }
  }
});

test("remote WebAdmin keeps exact chat totals and strips the upstream dashboard", () => {
  const received = "18446744073709551615";
  const status = { ...snapshot, chat: { received: Number(received), rejected: 2 },
    dashboard: { schema: 1, chat_received: received, private: "do-not-forward" } };
  const projection = parseRemoteSummary(status);
  assert.deepEqual(projection.chat, { received, rejected: 2 });
  assert.ok(!JSON.stringify(projection).includes("do-not-forward"));
  const response = { schema: 1, mode: "read-only", ...projection };
  assert.deepEqual(parseRemoteSummaryResponse(response)?.chat, projection.chat);
  assert.equal(parseRemoteSummaryResponse({ ...response, chat: { received: "18446744073709551616", rejected: 2 } }), null);
  assert.throws(() => parseRemoteSummary({ ...status, dashboard: { ...status.dashboard, chat_received: "7" } }));
});
