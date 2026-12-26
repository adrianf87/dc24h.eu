import assert from "node:assert/strict";
import { test } from "node:test";
import { DASHBOARD_COUNTERS, parseDashboard } from "../src/lib/dashboard.ts";
import { observeSearch, searchIntervals } from "../src/lib/search-monitoring.ts";
import { parseSnapshot } from "../src/lib/status.ts";
import { observeTransfers, transferIntervals } from "../src/lib/transfer-monitoring.ts";
import { searchSnapshot, snapshot, transferConfiguration } from "./fixtures.ts";
import { TRANSFER_COUNTERS } from "../src/lib/transfer-status.ts";
import { KICK_COUNTERS } from "../src/lib/kick.ts";
import { MUTE_COUNTERS } from "../src/lib/mute.ts";

const kick = Object.fromEntries(KICK_COUNTERS.map((key) => [key, key === "succeeded" ? "18446744073709551615" : "0"]));
const mute = Object.fromEntries(MUTE_COUNTERS.map((key) => [key, "0"]));
mute.applied = "7";
mute.public_blocked = "8";
mute.private_blocked = "9";
const transfers = {
  statistics: Object.fromEntries(TRANSFER_COUNTERS.map((key, index) => [key, index + 1])),
  configuration: transferConfiguration,
};
const dashboard = {
  schema: 1,
  core_running: true,
  database_enabled: false,
  uptime_seconds: "3661",
  users_online: "4",
  users_peak: "6",
  users_logins: "23",
  connections_active: "7",
  connections_peak: "9",
  connections_accepted: "48",
  connections_rejected: "5",
  connections_closed: "41",
  security_rejected: "2",
  security_closed: "1",
  adc_frames: "144",
  adcs_handshakes: "3",
  bytes_received: "4096",
  bytes_sent: "8192",
  chat_received: "12",
  chat_public: "5",
  chat_private: "3",
  chat_rejected: "2",
  chat_flood_limited: "1",
  search_queries: "1",
  search_routed: "2",
  search_rejected: "3",
  search_results: "11",
  search_tracked: "1",
  transfers_ctm: "1",
  transfers_rcm: "11",
  transfers_peer_unsupported: "21",
  transfers_peer_failed: "22",
  kicks_succeeded: "18446744073709551615",
  kicks_refused: "0",
  mutes_applied: "7",
  mutes_public_blocked: "8",
  mutes_private_blocked: "9",
};
const full = {
  ...snapshot,
  kick,
  mute,
  search: searchSnapshot,
  transfers,
  dashboard,
};

test("dashboard allowlist keeps decimal strings and drops unknown fields", () => {
  const parsed = parseDashboard({ ...dashboard, password: "DashboardSecret", nickname: "hidden" });
  assert.equal(parsed.schema, 1);
  assert.equal(parsed.kicks_succeeded, "18446744073709551615");
  assert.deepEqual(Object.keys(parsed).sort(), ["core_running", "database_enabled", "schema", ...DASHBOARD_COUNTERS].sort());
  assert.equal(JSON.stringify(parsed).includes("DashboardSecret"), false);
  assert.equal(parseSnapshot(snapshot).dashboard, undefined);
  const accepted = parseSnapshot({ ...full, dashboard: { ...dashboard, token: "DashboardSecret" } });
  assert.equal(accepted.dashboard?.bytes_received, "4096");
  assert.equal(JSON.stringify(accepted).includes("DashboardSecret"), false);
});

test("dashboard rejects a bad shape and a summary that disagrees with the snapshot", () => {
  for (const value of [null, [], {}, { ...dashboard, schema: 2 }, { ...dashboard, core_running: "true" }, { ...dashboard, bytes_received: 4096 }, { ...dashboard, users_online: "00" }, { ...dashboard, users_online: "-1" }, { ...dashboard, kicks_succeeded: "18446744073709551616" }]) {
    assert.throws(() => parseDashboard(value));
  }
  assert.throws(() => parseSnapshot({ ...full, dashboard: { ...dashboard, connections_active: "8" } }));
  assert.throws(() => parseSnapshot({ ...full, dashboard: { ...dashboard, core_running: false } }));
  assert.throws(() => parseSnapshot({ ...full, search: undefined }));
  assert.throws(() => parseSnapshot({ ...full, kick: { ...kick, succeeded: "1" } }));
  assert.throws(() => parseSnapshot({ ...full, dashboard: { ...dashboard, search_tracked: "2" } }));
});

test("status preserves exact application byte totals past the safe integer range", () => {
  const received = "9007199254740993";
  const sent = "18446744073709551615";
  const status = {
    ...full,
    network: { ...snapshot.network, received_bytes: Number(received), sent_bytes: Number(sent) },
    dashboard: { ...dashboard, bytes_received: received, bytes_sent: sent },
  };
  const normalized = parseSnapshot(status);
  assert.equal(normalized.network.received_bytes, received);
  assert.equal(normalized.network.sent_bytes, sent);
  assert.deepEqual(parseSnapshot(JSON.parse(JSON.stringify(normalized))), normalized);

  assert.throws(() => parseSnapshot({ ...status, dashboard: undefined }));
  assert.throws(() => parseSnapshot({ ...status, network: { ...status.network, received_bytes: 4096 } }));
  assert.throws(() => parseSnapshot({
    ...normalized, network: { ...normalized.network, received_bytes: "9007199254740992" },
  }));
  assert.throws(() => parseSnapshot({ ...full, network: { ...snapshot.network, received_bytes: "4096" } }));
});

test("status preserves all nine chat counters through uint64 saturation", () => {
  const maximum = "18446744073709551615";
  const keys = [
    ["received", "chat_received"], ["public_dispatches", "chat_public"],
    ["private_dispatches", "chat_private"], ["rejected", "chat_rejected"],
    ["flood_limited", "chat_flood_limited"], ["errors", "chat_errors"],
    ["queued", "chat_queued"], ["unavailable", "chat_unavailable"], ["refused", "chat_refused"],
  ];
  const chat = Object.fromEntries(keys.map(([key]) => [key, Number(maximum)]));
  const exact = Object.fromEntries(keys.map(([, key]) => [key, maximum]));
  const status = { ...full, chat, dashboard: { ...dashboard, ...exact } };
  const normalized = parseSnapshot(status);
  assert.deepEqual(normalized.chat, Object.fromEntries(keys.map(([key]) => [key, maximum])));
  assert.deepEqual(parseSnapshot(JSON.parse(JSON.stringify(normalized))), normalized);

  for (const chat_queued of [undefined, "18446744073709551616", "0001", "12", "9007199254740993"]) {
    assert.throws(() => parseSnapshot({ ...status, dashboard: { ...status.dashboard, chat_queued } }));
  }
});

test("wide dashboard counters survive adapter serialization and retain single-event deltas", () => {
  const maximum = "18446744073709551615";
  function read(exact: string) {
    return parseSnapshot({
      ...full,
      network: { ...snapshot.network, adc_frames: Number(maximum) },
      users: { ...snapshot.users, successful_logins: Number(maximum) },
      search: { ...searchSnapshot, statistics: { ...searchSnapshot.statistics, queries_received: Number(exact) } },
      transfers: { ...transfers, statistics: { ...transfers.statistics, ctm_received: Number(exact) } },
      dashboard: { ...dashboard, adc_frames: maximum, users_logins: maximum, search_queries: exact, transfers_ctm: exact },
    });
  }
  const before = read("18446744073709551614");
  const after = read(maximum);
  assert.equal(after.network.adc_frames, maximum);
  assert.equal(after.users.successful_logins, maximum);
  assert.equal(after.search?.statistics.queries_received, maximum);
  assert.equal(after.transfers?.statistics.ctm_received, maximum);
  assert.deepEqual(parseSnapshot(JSON.parse(JSON.stringify(after))), after);
  assert.equal(searchIntervals(observeSearch(observeSearch([], before, 1000), after, 2000))[0].queries, 1);
  assert.equal(transferIntervals(observeTransfers(observeTransfers([], before, 1000), after, 2000))[0].ctm, 1);
  assert.throws(() => parseSnapshot({ ...after, dashboard: { ...after.dashboard, search_queries: "1" } }));
  assert.throws(() => parseSnapshot({ ...after, dashboard: { ...after.dashboard, transfers_ctm: "1" } }));
});
