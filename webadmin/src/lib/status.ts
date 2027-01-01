import { counter, isUint64Decimal, readCounter } from "./dashboard.ts";
import type { StatusCounter } from "./dashboard.ts";
import { hasStatusIdentity, LOCAL_CLOCK_TOLERANCE_MS, monotonicObservationAge, record, type RemoteStatusProjection, validProductVersion } from "./status-contract.ts";
export { type DatabaseWorkerObservation, type HubSnapshot, type RemoteStatusProjection, type BanRefreshSnapshot, type MonitoringSample, UnsupportedStatusContract } from "./status-contract.ts";
export { parseSnapshot } from "./status-snapshot.ts";

export const MAX_STATUS_RESPONSE_BYTES = 24 * 1024;
export const WEBADMIN_VERSION = "0.9.20-rc.2+build.96";
export const WEBADMIN_RELEASE_NAME = "RC.2 Build 96";

export function parseRemoteSummary(value: unknown, receiptUnixMs = Date.now()): RemoteStatusProjection {
  const root = record(value);
  const server = record(root.server);
  const network = record(root.network);
  const users = record(root.users);
  const chat = record(root.chat);
  if (!hasStatusIdentity(root, server) ||
    !validProductVersion(server.version) ||
    typeof server.core_running !== "boolean") throw new Error("Invalid remote status schema");

  const chatCounter = (value: unknown, key: "chat_received" | "chat_rejected"): StatusCounter => {
    if (typeof value !== "number") throw new Error("Invalid remote chat counter");
    if (Number.isSafeInteger(value)) return counter(value);
    const dashboard = record(root.dashboard);
    const exact = dashboard[key];
    if (dashboard.schema !== 1 || !isUint64Decimal(exact)) throw new Error("Invalid remote chat counter");
    return readCounter(value, exact);
  };

  // Construct new objects from a fixed whitelist. Unknown upstream fields,
  // even nested or incorrectly typed private sections, are never included.
  const result: RemoteStatusProjection = {
    server: { version: server.version, running: server.core_running,
      uptime_seconds: counter(server.uptime_seconds) },
    network: { active_connections: counter(network.active_connections),
      accepted_connections: counter(network.accepted_connections) },
    users: { online: counter(users.online), peak_online: counter(users.peak_online) },
    chat: { received: chatCounter(chat.received, "chat_received"), rejected: chatCounter(chat.rejected, "chat_rejected") },
  };
  if (network.security_rejected !== undefined)
    result.network.security_rejected = counter(network.security_rejected);
  // Source freshness is unknown until the reactor provides a sample. Earlier
  // v1 servers can also omit it. Reject a malformed sample when present.
  if (root.observation !== undefined) {
    const observed = record(root.observation);
    if (Object.keys(observed).sort().join(",") !== "observed_unix_ms,schema" ||
        observed.schema !== 1 || !Number.isSafeInteger(receiptUnixMs) ||
        receiptUnixMs < 0 || !Number.isSafeInteger(observed.observed_unix_ms) ||
        (observed.observed_unix_ms as number) < 0) throw new Error("Invalid C++ observation");
    const age = root.observation_age_ms === undefined
      ? receiptUnixMs - (observed.observed_unix_ms as number)
      : monotonicObservationAge(root.observation_age_ms);
    // Older hubs use the wall clock, whose resolution can differ between processes.
    if (!Number.isSafeInteger(age) || age < -LOCAL_CLOCK_TOLERANCE_MS || age > 10_000)
      throw new Error("C++ observation outside bounded source age");
    result.observation = { schema: 1, source_age_ms: Math.max(0, age) };
  }
  if (root.search !== undefined) {
    const statistics = record(record(root.search).statistics);
    result.search = { queries: counter(statistics.queries_received),
      results: counter(statistics.results_received) };
  }
  if (root.transfers !== undefined) {
    const statistics = record(record(root.transfers).statistics);
    result.transfers = { ctm: counter(statistics.ctm_received),
      rcm: counter(statistics.rcm_received) };
  }
  return result;
}

export function duration(seconds: StatusCounter, locale = "en-US"): string {
  const format = (value: bigint, unit: string) =>
    new Intl.NumberFormat(locale, { style: "unit", unit, unitDisplay: locale.startsWith("pl") ? "short" : "narrow" }).format(value);
  const total = BigInt(seconds);
  const days = total / 86400n;
  const hours = total / 3600n % 24n;
  const minutes = total / 60n % 60n;
  const remainder = total % 60n;
  if (days) return `${format(days, "day")} ${format(hours, "hour")}`;
  if (hours) return `${format(hours, "hour")} ${format(minutes, "minute")}`;
  if (minutes) return `${format(minutes, "minute")} ${format(remainder, "second")}`;
  return format(remainder, "second");
}
