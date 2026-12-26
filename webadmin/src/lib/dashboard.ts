export const DASHBOARD_COUNTERS = [
  "uptime_seconds",
  "users_online",
  "users_peak",
  "users_logins",
  "connections_active",
  "connections_peak",
  "connections_accepted",
  "connections_rejected",
  "connections_closed",
  "security_rejected",
  "security_closed",
  "adc_frames",
  "adcs_handshakes",
  "bytes_received",
  "bytes_sent",
  "chat_received",
  "chat_public",
  "chat_private",
  "chat_rejected",
  "chat_flood_limited",
  "search_queries",
  "search_routed",
  "search_rejected",
  "search_results",
  "search_tracked",
  "transfers_ctm",
  "transfers_rcm",
  "transfers_peer_unsupported",
  "transfers_peer_failed",
  "kicks_succeeded",
  "kicks_refused",
  "mutes_applied",
  "mutes_public_blocked",
  "mutes_private_blocked",
] as const;
export type DashboardCounter = (typeof DASHBOARD_COUNTERS)[number];
const extraChatCounters = ["chat_errors", "chat_queued", "chat_unavailable", "chat_refused"] as const;
export interface DashboardSnapshot extends Record<DashboardCounter, string>, Partial<Record<(typeof extraChatCounters)[number], string>> {
  schema: 1;
  core_running: boolean;
  database_enabled: boolean;
}
const decimal = /^(0|[1-9]\d{0,19})$/;
const maxUint64 = 18446744073709551615n;
export function isUint64Decimal(value: unknown): value is string {
  return typeof value === "string" && decimal.test(value) && BigInt(value) <= maxUint64;
}

export type StatusCounter = number | string;

export function counter(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0)
    throw new Error("Invalid API counter");
  return value;
}

export function readCounter(value: unknown, exact?: string): StatusCounter {
  if (exact === undefined) return counter(value);
  const numeric = Number(exact);
  if (Number.isSafeInteger(numeric) && value === numeric) return numeric;
  // The native JSON number can round. The validated dashboard decimal survives
  // both the first parse and the adapter's normalized JSON response.
  if (!Number.isSafeInteger(numeric) && (value === numeric || value === exact)) return exact;
  throw new Error("Inconsistent dashboard");
}

export function parseDashboard(value: unknown): DashboardSnapshot {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new Error("Invalid dashboard");
  const data = value as Record<string, unknown>;
  if (data.schema !== 1) throw new Error("Invalid dashboard schema");
  if (
    typeof data.core_running !== "boolean" ||
    typeof data.database_enabled !== "boolean"
  ) {
    throw new Error("Invalid dashboard flag");
  }
  const result = {
    schema: 1 as const,
    core_running: data.core_running,
    database_enabled: data.database_enabled,
  } as DashboardSnapshot;
  for (const key of DASHBOARD_COUNTERS) {
    const count = data[key];
    if (!isUint64Decimal(count)) throw new Error("Invalid dashboard counter");
    result[key] = count;
  }
  for (const key of extraChatCounters) {
    const count = data[key];
    if (count === undefined) continue;
    if (!isUint64Decimal(count)) throw new Error("Invalid dashboard counter");
    result[key] = count;
  }
  return result;
}
