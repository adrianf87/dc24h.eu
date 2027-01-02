import assert from "node:assert/strict";
import { test } from "node:test";
import { parseSnapshot, parseRemoteSummary, duration, UnsupportedStatusContract } from "../src/lib/status.ts";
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
  const slowMode = { ...candidate,
    chat: { ...snapshot.chat, slow_mode_observed: "18446744073709551615", slow_mode_limited: "2" },
    chat_configuration: { ...candidate.chat_configuration,
      guest_slow_mode: { mode: "observe", interval_seconds: 25, peer: "private fixture" } },
  };
  const parsedSlowMode = parseSnapshot(slowMode);
  assert.equal(parsedSlowMode.chat.slow_mode_observed, "18446744073709551615");
  assert.equal(parsedSlowMode.chat.slow_mode_limited, "2");
  assert.deepEqual(parsedSlowMode.chat_configuration?.guest_slow_mode, { mode: "observe", interval_seconds: 25 });
  assert.deepEqual(parseRemoteSummary(slowMode), parseRemoteSummary(snapshot));
  assert.throws(() => parseSnapshot({ ...slowMode, chat: { ...slowMode.chat, slow_mode_observed: "18446744073709551616" } }));
  for (const invalid of [
    { max_text_bytes: 0 }, { max_text_bytes: 16385 }, { private_enabled: "off" }, { welcome_enabled: undefined },
    { anti_flood: undefined }, { anti_flood: [] },
    { anti_flood: { ...chatConfiguration.anti_flood, message_burst: 1_000_001 } },
    { anti_flood: { ...chatConfiguration.anti_flood, max_bytes_per_second: 16_777_217 } },
    { anti_flood: { ...chatConfiguration.anti_flood, byte_burst: 16383 } },
    { guest_slow_mode: { mode: "automatic", interval_seconds: 5 } },
    { guest_slow_mode: { mode: "enforce", interval_seconds: 301 } },
  ]) assert.throws(() => parseSnapshot({ ...snapshot, chat_configuration: { ...chatConfiguration, ...invalid } }));
});
test("the local ADCS link carries the keyprint of the reported certificate", () => {
  const adcs_keyprint = "SHA256/" + "A".repeat(51) + "Q";
  const pinned_adcs_url = "adcs://[2001:db8::1]:1512/?kp=" + adcs_keyprint;
  const candidate = { ...snapshot, server: { ...snapshot.server, adcs_keyprint, pinned_adcs_url } };
  assert.equal(parseSnapshot(candidate).server.adcs_keyprint, adcs_keyprint);
  assert.equal(parseSnapshot(candidate).server.pinned_adcs_url, pinned_adcs_url);
  assert.deepEqual(parseRemoteSummary(candidate), parseRemoteSummary(snapshot));
  for (const url of [
    "https://example.test/?kp=" + adcs_keyprint,
    "adcs://name@example.test/?kp=" + adcs_keyprint,
    "adcs://example.test/somewhere/?kp=" + adcs_keyprint,
    "adcs://example.test/?kp=SHA256/" + "A".repeat(52),
  ]) assert.throws(() => parseSnapshot({ ...candidate, server: { ...candidate.server, pinned_adcs_url: url } }));
  assert.throws(() => parseSnapshot({ ...candidate, server: { ...candidate.server, adcs_keyprint: undefined } }));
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
