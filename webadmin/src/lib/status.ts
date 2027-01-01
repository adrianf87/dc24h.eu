import { PRODUCT_NAME } from "./branding.ts";
import { counter, isUint64Decimal, parseDashboard, readCounter } from "./dashboard.ts";
import type { DashboardSnapshot, StatusCounter } from "./dashboard.ts";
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
import { parseChatConfiguration } from "./chat-configuration.ts";
import type { ChatConfiguration } from "./chat-configuration.ts";
import { isHubDescription, isHubName, isHubProfileField, isSendUserInfo, parseBotProfile } from "./hub-name.ts";
import { parseShareLimits, parseUserCapacityUsage, parseUserLimitConfiguration, parseUserLimitOverrides, parseUserLimits } from "./user-limits.ts";
import type { ShareLimits, UserCapacityUsage, UserLimitConfiguration, UserLimitOverrides, UserLimits } from "./user-limits.ts";
const PRODUCT_ID = "dc24h";
const STATUS_API_VERSION = "v1";
const LOCAL_CLOCK_TOLERANCE_MS = 100;
export const MAX_STATUS_RESPONSE_BYTES = 24 * 1024;
export const WEBADMIN_VERSION = "0.9.20-rc.2+build.96";
export const WEBADMIN_RELEASE_NAME = "RC.2 Build 96";
export interface DatabaseWorkerObservation {
  healthy: boolean;
  checked_unix_ms: number;
  last_success_unix_ms?: number;
}

export interface HubSnapshot {
  api_version: typeof STATUS_API_VERSION;
  observation?: { schema: 1; observed_unix_ms: number; source_age_ms?: number; uptime_ms?: number };
  server: {
    product_id: typeof PRODUCT_ID;
    name: typeof PRODUCT_NAME;
    version: string;
    instance_id?: string;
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
    user_limit_overrides?: UserLimitOverrides;
    user_limit_configuration?: UserLimitConfiguration;
    user_limit_revision?: string;
    core_running: boolean;
    uptime_seconds: StatusCounter;
  };
  network: {
    active_connections: number;
    accepted_connections: StatusCounter;
    adc_frames: StatusCounter;
    adcs_handshakes: StatusCounter;
    security_rejected: StatusCounter;
    security_closed: StatusCounter;
    rejected_connections: StatusCounter;
    closed_connections: StatusCounter;
    received_bytes: StatusCounter;
    sent_bytes: StatusCounter;
    peak_connections: number;
  };
  users: { online: number; peak_online: number; successful_logins: StatusCounter };
  user_capacity?: UserCapacityUsage;
  chat: {
    received: StatusCounter;
    public_dispatches: StatusCounter;
    private_dispatches: StatusCounter;
    rejected: StatusCounter;
    flood_limited: StatusCounter;
    errors: StatusCounter;
    queued: StatusCounter;
    unavailable: StatusCounter;
    refused: StatusCounter;
  };
  chat_configuration?: ChatConfiguration;
  kick?: KickSnapshot;
  ban_refresh?: BanRefreshSnapshot;
  mute?: MuteSnapshot;
  dashboard?: DashboardSnapshot;
  search?: SearchSnapshot;
  transfers?: TransferSnapshot;
  database: {
    enabled: boolean;
    reachable?: boolean;
    checked_unix_ms?: number;
    ban_scheduler?: DatabaseWorkerObservation;
    ban_scheduler_blocked_since_unix_ms?: number;
    ban_scheduler_blocked_for_ms?: number;
    account_refresh?: DatabaseWorkerObservation;
  };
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
  chat: { received: StatusCounter; rejected: StatusCounter };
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
function isDatabaseTimestamp(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= 253402300799999;
}

function parseDatabaseWorker(value: unknown): DatabaseWorkerObservation {
  const { healthy, checked_unix_ms, last_success_unix_ms } = record(value);
  if (typeof healthy !== "boolean" || !isDatabaseTimestamp(checked_unix_ms) ||
      (last_success_unix_ms !== undefined && !isDatabaseTimestamp(last_success_unix_ms))) {
    throw new Error("Invalid database worker status");
  }
  // An adjustment to the wall clock can put a previous success after the latest attempt.
  return { healthy, checked_unix_ms, ...(last_success_unix_ms === undefined ? {} : { last_success_unix_ms }) };
}

function parseDatabase(value: unknown): HubSnapshot["database"] {
  const { enabled, reachable, checked_unix_ms, ban_scheduler, ban_scheduler_blocked_since_unix_ms,
    ban_scheduler_blocked_for_ms, account_refresh } = record(value);
  if (typeof enabled !== "boolean" || (reachable !== undefined && typeof reachable !== "boolean") ||
      (checked_unix_ms !== undefined && (!enabled || typeof reachable !== "boolean" || !isDatabaseTimestamp(checked_unix_ms))) ||
      (ban_scheduler_blocked_since_unix_ms !== undefined &&
        (checked_unix_ms === undefined || !isDatabaseTimestamp(ban_scheduler_blocked_since_unix_ms))) ||
      (ban_scheduler_blocked_for_ms !== undefined &&
        (ban_scheduler_blocked_since_unix_ms === undefined || typeof ban_scheduler_blocked_for_ms !== "number" ||
          !Number.isSafeInteger(ban_scheduler_blocked_for_ms) || ban_scheduler_blocked_for_ms < 0)) ||
      (!enabled && (ban_scheduler !== undefined || account_refresh !== undefined))) {
    throw new Error("Invalid database status");
  }
  return {
    enabled,
    ...(enabled && reachable !== undefined ? { reachable } : {}),
    ...(checked_unix_ms === undefined ? {} : { checked_unix_ms }),
    ...(ban_scheduler === undefined ? {} : { ban_scheduler: parseDatabaseWorker(ban_scheduler) }),
    ...(ban_scheduler_blocked_since_unix_ms === undefined ? {} : { ban_scheduler_blocked_since_unix_ms }),
    ...(ban_scheduler_blocked_for_ms === undefined ? {} : { ban_scheduler_blocked_for_ms }),
    ...(account_refresh === undefined ? {} : { account_refresh: parseDatabaseWorker(account_refresh) }),
  };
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

function monotonicObservationAge(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0)
    throw new Error("Invalid C++ observation age");
  return value;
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
    if (!isUint64Decimal(field)) throw new Error("Invalid monitoring sample");
    parsed[key] = field;
  }
  return parsed;
}
export function parseSnapshot(value: unknown, receiptUnixMs?: number): HubSnapshot {
  const root = record(value);
  const server = record(root.server);
  const instanceId = server.instance_id;
  if (hasProductIdentity(server) &&
      typeof root.api_version === "string" && root.api_version !== STATUS_API_VERSION) {
    throw new UnsupportedStatusContract("Unsupported status API version");
  }
  const network = record(root.network),
    database = parseDatabase(root.database),
    users = record(root.users),
    chat = record(root.chat);
  if (
    !hasStatusIdentity(root, server) ||
    !validProductVersion(server.version) ||
    (instanceId !== undefined &&
      (typeof instanceId !== "string" || instanceId.length !== 32 || !/^[0-9a-f]{32}$/.test(instanceId))) ||
    typeof server.core_running !== "boolean" ||
    (server.hub_name !== undefined && !isHubName(server.hub_name)) ||
    (server.hub_name_editable !== undefined &&
      (typeof server.hub_name_editable !== "boolean" || server.hub_name === undefined)) ||
    (server.hub_description !== undefined && !isHubDescription(server.hub_description)) ||
    (server.hub_topic !== undefined && !isHubProfileField(server.hub_topic)) ||
    (server.hub_profile_editable !== undefined &&
      (typeof server.hub_profile_editable !== "boolean" || server.hub_name === undefined ||
        server.hub_description === undefined || server.hub_topic === undefined)) ||
    (server.hub_send_user_info !== undefined && !isSendUserInfo(server.hub_send_user_info)) ||
    (server.user_limit_revision !== undefined && !isUint64Decimal(server.user_limit_revision))
  ) {
    throw new Error("Invalid API schema");
  }
  const configuration = root.configuration === undefined ? undefined : parseConfiguration(root.configuration);
  const chatConfiguration = root.chat_configuration === undefined ? undefined : parseChatConfiguration(root.chat_configuration);
  if(configuration && configuration.database.enabled !== database.enabled) throw new Error("Inconsistent database configuration");
  const kick = root.kick === undefined ? undefined : parseKick(root.kick);
  const ban_refresh = root.ban_refresh === undefined ? undefined : parseBanRefresh(root.ban_refresh);
  const mute = root.mute === undefined ? undefined : parseMute(root.mute);
  const dashboard = root.dashboard === undefined ? undefined : parseDashboard(root.dashboard);
  const search = root.search === undefined ? undefined : parseSearch(root.search, dashboard);
  const transfers = root.transfers === undefined ? undefined : parseTransfers(root.transfers, dashboard);
  const monitoring = root.monitoring === undefined ? undefined : parseMonitoring(root.monitoring);
  const observation = root.observation === undefined ? undefined
    : parseLocalObservation(root, receiptUnixMs);
  const uptime = readCounter(server.uptime_seconds, dashboard?.uptime_seconds);
  const networkValues = {
    active_connections: counter(network.active_connections),
    accepted_connections: readCounter(network.accepted_connections, dashboard?.connections_accepted),
    adc_frames: readCounter(network.adc_frames, dashboard?.adc_frames),
    adcs_handshakes: readCounter(network.adcs_handshakes, dashboard?.adcs_handshakes),
    security_rejected: readCounter(network.security_rejected, dashboard?.security_rejected),
    security_closed: readCounter(network.security_closed, dashboard?.security_closed),
    rejected_connections: readCounter(network.rejected_connections, dashboard?.connections_rejected),
    closed_connections: readCounter(network.closed_connections, dashboard?.connections_closed),
    received_bytes: readCounter(network.received_bytes, dashboard?.bytes_received),
    sent_bytes: readCounter(network.sent_bytes, dashboard?.bytes_sent),
    peak_connections: counter(network.peak_connections),
  };
  const userValues = {
    online: counter(users.online),
    peak_online: counter(users.peak_online),
    successful_logins: readCounter(users.successful_logins, dashboard?.users_logins),
  };
  const chatValues = {
    received: readCounter(chat.received, dashboard?.chat_received),
    public_dispatches: readCounter(chat.public_dispatches, dashboard?.chat_public),
    private_dispatches: readCounter(chat.private_dispatches, dashboard?.chat_private),
    rejected: readCounter(chat.rejected, dashboard?.chat_rejected),
    flood_limited: readCounter(chat.flood_limited, dashboard?.chat_flood_limited),
    errors: readCounter(chat.errors, dashboard?.chat_errors),
    queued: readCounter(chat.queued, dashboard?.chat_queued),
    unavailable: readCounter(chat.unavailable, dashboard?.chat_unavailable),
    refused: readCounter(chat.refused, dashboard?.chat_refused),
  };
  if (dashboard) {
    if (
      dashboard.core_running !== server.core_running ||
      dashboard.database_enabled !== database.enabled ||
      dashboard.connections_active !== String(networkValues.active_connections) ||
      dashboard.connections_peak !== String(networkValues.peak_connections) ||
      dashboard.users_online !== String(userValues.online) ||
      dashboard.users_peak !== String(userValues.peak_online)
    ) {
      throw new Error("Inconsistent dashboard");
    }
    if (!kick || !mute || !search || !transfers) throw new Error("Incomplete dashboard");
    if (
      dashboard.kicks_succeeded !== kick.succeeded ||
      dashboard.kicks_refused !== kick.refused ||
      dashboard.mutes_applied !== mute.applied ||
      dashboard.mutes_public_blocked !== mute.public_blocked ||
      dashboard.mutes_private_blocked !== mute.private_blocked ||
      dashboard.search_tracked !== String(search.statistics.tracked_searches)
    ) {
      throw new Error("Inconsistent dashboard");
    }
  }
  // Normalize the allowlisted fields; never forward unknown data or credentials.
  return {
    api_version: STATUS_API_VERSION,
    ...(observation === undefined ? {} : { observation }),
    ...(kick === undefined ? {} : { kick }),
    ...(ban_refresh === undefined ? {} : { ban_refresh }),
    ...(mute === undefined ? {} : { mute }),
    ...(dashboard === undefined ? {} : { dashboard }),
    server: {
      product_id: PRODUCT_ID,
      name: PRODUCT_NAME,
      version: server.version,
      ...(instanceId === undefined ? {} : { instance_id: instanceId }),
      ...(server.hub_name === undefined ? {} : { hub_name: server.hub_name }),
      ...(server.hub_name_editable === undefined ? {} : { hub_name_editable: server.hub_name_editable }),
      ...(server.hub_description === undefined ? {} : { hub_description: server.hub_description }),
      ...(server.hub_topic === undefined ? {} : { hub_topic: server.hub_topic }),
      ...(server.hub_profile_editable === undefined ? {} : { hub_profile_editable: server.hub_profile_editable }),
      ...(server.hub_send_user_info === undefined ? {} : { hub_send_user_info: server.hub_send_user_info }),
      ...parseBotProfile(server.bot_nickname, server.bot_description),
      ...(server.share_limits === undefined ? {} : { share_limits: parseShareLimits(server.share_limits) }),
      ...(server.user_limits === undefined ? {} : { user_limits: parseUserLimits(server.user_limits) }),
      ...(server.user_limit_overrides === undefined ? {} : { user_limit_overrides: parseUserLimitOverrides(server.user_limit_overrides) }),
      ...(server.user_limit_configuration === undefined ? {} :
        { user_limit_configuration: parseUserLimitConfiguration(server.user_limit_configuration) }),
      ...(server.user_limit_revision === undefined ? {} : { user_limit_revision: server.user_limit_revision }),
      core_running: server.core_running,
      uptime_seconds: uptime,
    },
    network: networkValues,
    users: userValues,
    ...(root.user_capacity === undefined ? {} : { user_capacity: parseUserCapacityUsage(root.user_capacity) }),
    chat: chatValues,
    ...(chatConfiguration === undefined ? {} : { chat_configuration: chatConfiguration }),
    database,
    ...(configuration === undefined ? {} : {configuration}),
    ...(search === undefined ? {} : { search }),
    ...(transfers === undefined ? {} : { transfers }),
    ...(monitoring === undefined ? {} : { monitoring }),
  };
}

function parseLocalObservation(root: Record<string, unknown>, receiptUnixMs?: number): NonNullable<HubSnapshot["observation"]> {
  const { schema, observed_unix_ms, source_age_ms, uptime_ms } = record(root.observation);
  if (schema !== 1 || typeof observed_unix_ms !== "number" ||
      !Number.isSafeInteger(observed_unix_ms) || observed_unix_ms < 0) {
    throw new Error("Invalid C++ observation");
  }
  const uptime = root.observation_uptime_ms === undefined ? uptime_ms : root.observation_uptime_ms;
  const observation: NonNullable<HubSnapshot["observation"]> = {
    schema, observed_unix_ms, ...(uptime === undefined ? {} : { uptime_ms: counter(uptime) }),
  };
  if (root.observation_age_ms !== undefined)
    return { ...observation, source_age_ms: monotonicObservationAge(root.observation_age_ms) };
  // The adapter and hub share a clock. Preserve the age when the browser
  // validates the adapter's response, since its own wall clock may differ.
  const age = receiptUnixMs === undefined ? source_age_ms : receiptUnixMs - observed_unix_ms;
  if (age === undefined) return observation;
  // C++ and Node can read the same host clock at different resolutions.
  const minimumAge = receiptUnixMs === undefined ? 0 : -LOCAL_CLOCK_TOLERANCE_MS;
  if (typeof age !== "number" || !Number.isSafeInteger(age) || age < minimumAge) {
    throw new Error("Invalid C++ observation age");
  }
  return { ...observation, source_age_ms: Math.max(0, age) };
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
