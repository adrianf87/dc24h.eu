import { PRODUCT_NAME } from "./branding.ts";
import { counter, isUint64Decimal, parseDashboard, readCounter } from "./dashboard.ts";
import {parseMute} from "./mute.ts";
import {parseKick} from "./kick.ts";
import { parseTransfers } from "./transfer-status.ts";
import { parseSearch } from "./search-status.ts";
import { parseConfiguration } from "./configuration.ts";
import { parseChatConfiguration } from "./chat-configuration.ts";
import { isHublistAddress } from "./hublist.ts";
import { isHubDescription, isHubName, isHubProfileField, isSendUserInfo, parseBotProfile } from "./hub-name.ts";
import { parseShareLimits, parseUserCapacityUsage, parseUserLimitConfiguration, parseUserLimitOverrides, parseUserLimits } from "./user-limits.ts";
import { type BanRefreshSnapshot, type DatabaseWorkerObservation, hasProductIdentity, hasStatusIdentity, type HubSnapshot, LOCAL_CLOCK_TOLERANCE_MS, type MonitoringSample, monotonicObservationAge, PRODUCT_ID, record, STATUS_API_VERSION, UnsupportedStatusContract, validProductVersion } from "./status-contract.ts";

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
  const { adcs_keyprint, pinned_adcs_url } = server;
  if (hasProductIdentity(server) &&
      typeof root.api_version === "string" && root.api_version !== STATUS_API_VERSION) {
    throw new UnsupportedStatusContract("Unsupported status API version");
  }
  if ((adcs_keyprint !== undefined &&
      (typeof adcs_keyprint !== "string" || !/^SHA256\/[A-Z2-7]{51}[AQ]$/.test(adcs_keyprint))) ||
      (pinned_adcs_url !== undefined &&
        (typeof pinned_adcs_url !== "string" || adcs_keyprint === undefined ||
         !isHublistAddress(pinned_adcs_url) || !pinned_adcs_url.endsWith("/?kp=" + adcs_keyprint) ||
         !/^adcs:\/\/[^/?#]+$/.test(pinned_adcs_url.slice(0, -("/?kp=".length + adcs_keyprint.length)))))) {
    throw new Error("Invalid ADCS certificate identity");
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
    (server.hub_role_welcome_editable !== undefined &&
      (typeof server.hub_role_welcome_editable !== "boolean" || (server.hub_role_welcome_editable && !server.hub_profile_editable))) ||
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
  const { slow_mode_observed, slow_mode_limited } = chat;
  if ((slow_mode_observed !== undefined && !isUint64Decimal(slow_mode_observed)) ||
      (slow_mode_limited !== undefined && !isUint64Decimal(slow_mode_limited))) {
    throw new Error("Invalid chat slow-mode counter");
  }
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
    ...(slow_mode_observed === undefined ? {} : { slow_mode_observed }),
    ...(slow_mode_limited === undefined ? {} : { slow_mode_limited }),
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
      ...(adcs_keyprint === undefined ? {} : { adcs_keyprint }),
      ...(pinned_adcs_url === undefined ? {} : { pinned_adcs_url }),
      ...(instanceId === undefined ? {} : { instance_id: instanceId }),
      ...(server.hub_name === undefined ? {} : { hub_name: server.hub_name }),
      ...(server.hub_name_editable === undefined ? {} : { hub_name_editable: server.hub_name_editable }),
      ...(server.hub_description === undefined ? {} : { hub_description: server.hub_description }),
      ...(server.hub_topic === undefined ? {} : { hub_topic: server.hub_topic }),
      ...(server.hub_profile_editable === undefined ? {} : { hub_profile_editable: server.hub_profile_editable }),
      ...(server.hub_role_welcome_editable === undefined ? {} : { hub_role_welcome_editable: server.hub_role_welcome_editable }),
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
