import { PRODUCT_NAME } from "./branding.ts";
import { isUint64Decimal, parseDashboard } from "./dashboard.ts";
import type { DashboardSnapshot } from "./dashboard.ts";
import {parseMute} from "./mute.ts";
import type {MuteSnapshot} from "./mute.ts";
import {parseKick} from "./kick.ts";
import type {KickSnapshot} from "./kick.ts";
import { parseTransfers } from "./transfer-status.ts";
import type { TransferSnapshot } from "./transfer-status.ts";
import { parseSearch } from "./search-status.ts";
import type { SearchSnapshot } from "./search-status.ts";
import { parseConfiguration } from "./configuration.ts";
import type { StartupConfiguration } from "./configuration.ts";
import { isHubName, isHubProfileField, isSendUserInfo, parseBotProfile } from "./hub-name.ts";
import { parseShareLimits, parseUserLimits } from "./user-limits.ts";
import type { ShareLimits, UserLimits } from "./user-limits.ts";
const PRODUCT_ID = "dc24h";
const STATUS_API_VERSION = "v1";
export const WEBADMIN_VERSION = "0.9.20-rc.2+build.85";
export const WEBADMIN_RELEASE_NAME = "RC.2 Build 85";
type ChatCounter = number | string;
export interface HubSnapshot {
  api_version: typeof STATUS_API_VERSION;
  server: {
    product_id: typeof PRODUCT_ID;
    name: typeof PRODUCT_NAME;
    version: string;
    hub_name?: string;
    hub_name_editable?: boolean;
    hub_description?: string;
    hub_topic?: string;
    hub_profile_editable?: boolean;
    hub_send_user_info?: 0 | 1;
    bot_nickname?: string;
    bot_description?: string;
    share_limits?: ShareLimits;
    user_limits?: UserLimits;
    core_running: boolean;
    uptime_seconds: number;
  };
  network: {
    active_connections: number;
    accepted_connections: number;
    adc_frames: number;
    adcs_handshakes: number;
    security_rejected: number;
    security_closed: number;
    rejected_connections: number;
    closed_connections: number;
    received_bytes: number | string;
    sent_bytes: number | string;
    peak_connections: number;
  };
  users: { online: number; peak_online: number; successful_logins: number };
  chat: {
    received: ChatCounter;
    public_dispatches: ChatCounter;
    private_dispatches: ChatCounter;
    rejected: ChatCounter;
    flood_limited: ChatCounter;
    errors: ChatCounter;
    queued: ChatCounter;
    unavailable: ChatCounter;
    refused: ChatCounter;
  };
  kick?: KickSnapshot;
  ban_refresh?: BanRefreshSnapshot;
  mute?: MuteSnapshot;
  dashboard?: DashboardSnapshot;
  search?: SearchSnapshot;
  transfers?: TransferSnapshot;
  database: { enabled: boolean };
  configuration?: StartupConfiguration;
  monitoring?: MonitoringSample;
}
// Independent, server-side read-only projection for the remote WebAdmin.
// Never validate/forward unrelated local-admin sections (configuration,
// monitoring, audit or user identities) through this interface.
export interface RemoteStatusProjection {
  observation?: { schema: 1; source_age_ms: number };
  server: { version: string; running: boolean; uptime_seconds: number };
  network: { active_connections: number; accepted_connections: number; security_rejected?: number };
  users: { online: number; peak_online: number };
  chat: { received: ChatCounter; rejected: ChatCounter };
  search?: { queries: number; results: number };
  transfers?: { ctm: number; rcm: number };
}
export interface BanRefreshSnapshot {
  enabled: boolean; degraded: boolean; reads: string; failures: string; applied: string;
  sessions_closed: string; last_success_at: number;
}
function parseBanRefresh(value: unknown): BanRefreshSnapshot {
  const r=record(value);
  if(typeof r.enabled!=="boolean"||typeof r.degraded!=="boolean"||typeof r.last_success_at!=="number"||
    !Number.isSafeInteger(r.last_success_at)||r.last_success_at<0||r.last_success_at>253402300799)throw Error("Invalid ban refresh status");
  const decimal=(v:unknown):string=>{
    if(typeof v!=="string"||!/^(0|[1-9]\d{0,19})$/.test(v)||BigInt(v)>18446744073709551615n)throw Error("Invalid ban refresh counter");
    return v;
  };
  return {enabled:r.enabled,degraded:r.degraded,reads:decimal(r.reads),failures:decimal(r.failures),applied:decimal(r.applied),
    sessions_closed:decimal(r.sessions_closed),last_success_at:r.last_success_at};
}
export interface MonitoringSample {
  available: boolean;
  cpu_user_ms: string;
  cpu_system_ms: string;
  cpu_window_ms: string;
  cpu_delta_ms: string;
  rss_bytes: string;
  sessions_accepted: string;
  sessions_negotiating: string;
  sessions_identified: string;
  sessions_ready: string;
  sessions_closing: string;
  sessions_closed: string;
  sessions_created: string;
  sessions_completed: string;
  login_samples: string;
  login_last_ms: string;
  login_max_ms: string;
  reactor_samples: string;
  reactor_last_ms: string;
  reactor_max_ms: string;
}
const record = (value: unknown): Record<string, unknown> => {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new Error("Invalid API response");
  return value as Record<string, unknown>;
};
const counter = (value: unknown): number => {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0)
    throw new Error("Invalid API counter");
  return value;
};
function exactCounter(value: unknown, exact?: string): number | string {
  if (exact === undefined) return counter(value);
  const numeric = Number(exact);
  if (Number.isSafeInteger(numeric) && value === numeric) return numeric;
  // The parsed C++ number may be rounded. The validated dashboard decimal
  // preserves the exact value through the adapter, browser and JSON export.
  if (!Number.isSafeInteger(numeric) && (value === numeric || value === exact)) return exact;
  throw new Error("Inconsistent dashboard");
}
export class UnsupportedStatusContract extends Error {}

function validProductVersion(version: unknown): version is string {
  return typeof version === "string" &&
    /^(?:alpha-\d{1,3}\.\d{1,3}\.\d{1,3}|beta-\d{1,3}\.\d{1,3}(?:\.\d{1,3})?|\d{1,3}\.\d{1,3}\.\d{1,3}(?:-rc\.[1-9]\d{0,2}\+build\.[1-9]\d{0,5})?)$/.test(version);
}

function hasProductIdentity(server: Record<string, unknown>): boolean {
  return server.product_id === PRODUCT_ID && server.name === PRODUCT_NAME;
}

function hasStatusIdentity(root: Record<string, unknown>, server: Record<string, unknown>): boolean {
  return root.api_version === STATUS_API_VERSION && hasProductIdentity(server);
}
export function parseRemoteSummary(value: unknown, receiptUnixMs = Date.now()): RemoteStatusProjection {
  const root = record(value);
  const server = record(root.server);
  const network = record(root.network);
  const users = record(root.users);
  const chat = record(root.chat);
  if (!hasStatusIdentity(root, server) ||
    !validProductVersion(server.version) ||
    typeof server.core_running !== "boolean") throw new Error("Invalid remote status schema");

  const chatCounter = (value: unknown, key: "chat_received" | "chat_rejected"): ChatCounter => {
    if (typeof value !== "number") throw new Error("Invalid remote chat counter");
    if (Number.isSafeInteger(value)) return counter(value);
    const dashboard = record(root.dashboard);
    const exact = dashboard[key];
    if (dashboard.schema !== 1 || !isUint64Decimal(exact)) throw new Error("Invalid remote chat counter");
    return exactCounter(value, exact);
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
  // Old v1 servers predate source observations. Retain their metrics, but do
  // not invent source freshness. A malformed observation is not an old API:
  // it is evidence of a broken/forged status response and must be refused.
  if (root.observation !== undefined) {
    const observed = record(root.observation);
    if (Object.keys(observed).sort().join(",") !== "observed_unix_ms,schema" ||
        observed.schema !== 1 || !Number.isSafeInteger(receiptUnixMs) ||
        receiptUnixMs < 0 || !Number.isSafeInteger(observed.observed_unix_ms) ||
        (observed.observed_unix_ms as number) < 0) throw new Error("Invalid C++ observation");
    const age = receiptUnixMs - (observed.observed_unix_ms as number);
    if (!Number.isSafeInteger(age) || age < 0 || age > 10_000)
      throw new Error("C++ observation outside bounded source age");
    result.observation = { schema: 1, source_age_ms: age };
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
const decimalText = /^(0|[1-9][0-9]{0,19})$/;
const monitoringKeys = [
  "cpu_user_ms",
  "cpu_system_ms",
  "cpu_window_ms",
  "cpu_delta_ms",
  "rss_bytes",
  "sessions_accepted",
  "sessions_negotiating",
  "sessions_identified",
  "sessions_ready",
  "sessions_closing",
  "sessions_closed",
  "sessions_created",
  "sessions_completed",
  "login_samples",
  "login_last_ms",
  "login_max_ms",
  "reactor_samples",
  "reactor_last_ms",
  "reactor_max_ms",
] as const;
function parseMonitoring(value: unknown): MonitoringSample {
  const sample = record(value);
  if (typeof sample.available !== "boolean") throw new Error("Invalid monitoring sample");
  const parsed = { available: sample.available } as MonitoringSample;
  for (const key of monitoringKeys) {
    const field = sample[key];
    if (typeof field !== "string" || !decimalText.test(field)) throw new Error("Invalid monitoring sample");
    parsed[key] = field;
  }
  return parsed;
}
export function parseSnapshot(value: unknown): HubSnapshot {
  const root = record(value);
  const server = record(root.server);
  if (hasProductIdentity(server) &&
      typeof root.api_version === "string" && root.api_version !== STATUS_API_VERSION) {
    throw new UnsupportedStatusContract("Unsupported status API version");
  }
  const network = record(root.network),
    database = record(root.database),
    users = record(root.users),
    chat = record(root.chat);
  if (
    !hasStatusIdentity(root, server) ||
    !validProductVersion(server.version) ||
    typeof server.core_running !== "boolean" ||
    (server.hub_name !== undefined && !isHubName(server.hub_name)) ||
    (server.hub_name_editable !== undefined &&
      (typeof server.hub_name_editable !== "boolean" || server.hub_name === undefined)) ||
    (server.hub_description !== undefined && !isHubProfileField(server.hub_description)) ||
    (server.hub_topic !== undefined && !isHubProfileField(server.hub_topic)) ||
    (server.hub_profile_editable !== undefined &&
      (typeof server.hub_profile_editable !== "boolean" || server.hub_name === undefined ||
        server.hub_description === undefined || server.hub_topic === undefined)) ||
    (server.hub_send_user_info !== undefined && !isSendUserInfo(server.hub_send_user_info)) ||
    typeof database.enabled !== "boolean"
  ) {
    throw new Error("Invalid API schema");
  }
  const configuration = root.configuration === undefined ? undefined : parseConfiguration(root.configuration);
  if(configuration && configuration.database.enabled !== database.enabled) throw new Error("Inconsistent database configuration");
  const kick = root.kick === undefined ? undefined : parseKick(root.kick);
  const ban_refresh = root.ban_refresh === undefined ? undefined : parseBanRefresh(root.ban_refresh);
  const mute = root.mute === undefined ? undefined : parseMute(root.mute);
  const search = root.search === undefined ? undefined : parseSearch(root.search);
  const transfers = root.transfers === undefined ? undefined : parseTransfers(root.transfers);
  const dashboard = root.dashboard === undefined ? undefined : parseDashboard(root.dashboard);
  const monitoring = root.monitoring === undefined ? undefined : parseMonitoring(root.monitoring);
  const uptime = counter(server.uptime_seconds);
  const networkValues = {
    active_connections: counter(network.active_connections),
    accepted_connections: counter(network.accepted_connections),
    adc_frames: counter(network.adc_frames),
    adcs_handshakes: counter(network.adcs_handshakes),
    security_rejected: counter(network.security_rejected),
    security_closed: counter(network.security_closed),
    rejected_connections: counter(network.rejected_connections),
    closed_connections: counter(network.closed_connections),
    received_bytes: exactCounter(network.received_bytes, dashboard?.bytes_received),
    sent_bytes: exactCounter(network.sent_bytes, dashboard?.bytes_sent),
    peak_connections: counter(network.peak_connections),
  };
  const userValues = {
    online: counter(users.online),
    peak_online: counter(users.peak_online),
    successful_logins: counter(users.successful_logins),
  };
  const chatValues = {
    received: exactCounter(chat.received, dashboard?.chat_received),
    public_dispatches: exactCounter(chat.public_dispatches, dashboard?.chat_public),
    private_dispatches: exactCounter(chat.private_dispatches, dashboard?.chat_private),
    rejected: exactCounter(chat.rejected, dashboard?.chat_rejected),
    flood_limited: exactCounter(chat.flood_limited, dashboard?.chat_flood_limited),
    errors: exactCounter(chat.errors, dashboard?.chat_errors),
    queued: exactCounter(chat.queued, dashboard?.chat_queued),
    unavailable: exactCounter(chat.unavailable, dashboard?.chat_unavailable),
    refused: exactCounter(chat.refused, dashboard?.chat_refused),
  };
  if (dashboard) {
    const agree = (decimal: string, value: number) => {
      if (decimal !== String(value)) throw new Error("Inconsistent dashboard");
    };
    if (
      dashboard.core_running !== server.core_running ||
      dashboard.database_enabled !== database.enabled ||
      dashboard.uptime_seconds !== String(uptime)
    ) {
      throw new Error("Inconsistent dashboard");
    }
    agree(dashboard.connections_active, networkValues.active_connections);
    agree(dashboard.connections_peak, networkValues.peak_connections);
    agree(dashboard.connections_accepted, networkValues.accepted_connections);
    agree(dashboard.connections_rejected, networkValues.rejected_connections);
    agree(dashboard.connections_closed, networkValues.closed_connections);
    agree(dashboard.security_rejected, networkValues.security_rejected);
    agree(dashboard.security_closed, networkValues.security_closed);
    agree(dashboard.adc_frames, networkValues.adc_frames);
    agree(dashboard.adcs_handshakes, networkValues.adcs_handshakes);
    agree(dashboard.users_online, userValues.online);
    agree(dashboard.users_peak, userValues.peak_online);
    agree(dashboard.users_logins, userValues.successful_logins);
    if (!kick || !mute || !search || !transfers) throw new Error("Incomplete dashboard");
    if (
      dashboard.kicks_succeeded !== kick.succeeded ||
      dashboard.kicks_refused !== kick.refused ||
      dashboard.mutes_applied !== mute.applied ||
      dashboard.mutes_public_blocked !== mute.public_blocked ||
      dashboard.mutes_private_blocked !== mute.private_blocked
    ) {
      throw new Error("Inconsistent dashboard");
    }
    agree(dashboard.search_queries, search.statistics.queries_received);
    agree(dashboard.search_routed, search.statistics.queries_routed);
    agree(dashboard.search_rejected, search.statistics.queries_rejected);
    agree(dashboard.search_results, search.statistics.results_received);
    agree(dashboard.search_tracked, search.statistics.tracked_searches);
    agree(dashboard.transfers_ctm, transfers.statistics.ctm_received);
    agree(dashboard.transfers_rcm, transfers.statistics.rcm_received);
    agree(dashboard.transfers_peer_unsupported, transfers.statistics.peer_protocol_unsupported);
    agree(dashboard.transfers_peer_failed, transfers.statistics.peer_connection_failed);
  }
  // Normalize the allowlisted fields; never forward unknown data or credentials.
  return {
    api_version: STATUS_API_VERSION,
    ...(kick === undefined ? {} : { kick }),
    ...(ban_refresh === undefined ? {} : { ban_refresh }),
    ...(mute === undefined ? {} : { mute }),
    ...(dashboard === undefined ? {} : { dashboard }),
    server: {
      product_id: PRODUCT_ID,
      name: PRODUCT_NAME,
      version: server.version,
      ...(server.hub_name === undefined ? {} : { hub_name: server.hub_name }),
      ...(server.hub_name_editable === undefined ? {} : { hub_name_editable: server.hub_name_editable }),
      ...(server.hub_description === undefined ? {} : { hub_description: server.hub_description }),
      ...(server.hub_topic === undefined ? {} : { hub_topic: server.hub_topic }),
      ...(server.hub_profile_editable === undefined ? {} : { hub_profile_editable: server.hub_profile_editable }),
      ...(server.hub_send_user_info === undefined ? {} : { hub_send_user_info: server.hub_send_user_info }),
      ...parseBotProfile(server.bot_nickname, server.bot_description),
      ...(server.share_limits === undefined ? {} : { share_limits: parseShareLimits(server.share_limits) }),
      ...(server.user_limits === undefined ? {} : { user_limits: parseUserLimits(server.user_limits) }),
      core_running: server.core_running,
      uptime_seconds: uptime,
    },
    network: networkValues,
    users: userValues,
    chat: chatValues,
    database: { enabled: database.enabled },
    ...(configuration === undefined ? {} : {configuration}),
    ...(search === undefined ? {} : { search }),
    ...(transfers === undefined ? {} : { transfers }),
    ...(monitoring === undefined ? {} : { monitoring }),
  };
}
export function duration(seconds: number, locale = "en-US"): string {
  const format = (value: number, unit: string) =>
    new Intl.NumberFormat(locale, { style: "unit", unit, unitDisplay: locale.startsWith("pl") ? "short" : "narrow" }).format(value);
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor(seconds / 3600) % 24;
  const minutes = Math.floor(seconds / 60) % 60;
  const remainder = seconds % 60;
  if (days) return `${format(days, "day")} ${format(hours, "hour")}`;
  if (hours) return `${format(hours, "hour")} ${format(minutes, "minute")}`;
  if (minutes) return `${format(minutes, "minute")} ${format(remainder, "second")}`;
  return format(remainder, "second");
}
