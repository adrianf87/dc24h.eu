import { PRODUCT_NAME } from "./branding.ts";
import type { DashboardSnapshot, StatusCounter } from "./dashboard.ts";
import type {MuteSnapshot} from "./mute.ts";
import type {KickSnapshot} from "./kick.ts";
import type { TransferSnapshot } from "./transfer-status.ts";
import type { SearchSnapshot } from "./search-status.ts";
import type { StartupConfiguration } from "./configuration.ts";
import type { ChatConfiguration } from "./chat-configuration.ts";
import type { ShareLimits, UserCapacityUsage, UserLimitConfiguration, UserLimitOverrides, UserLimits } from "./user-limits.ts";

export const PRODUCT_ID = "dc24h";
export const STATUS_API_VERSION = "v1";
export const LOCAL_CLOCK_TOLERANCE_MS = 100;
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
    adcs_keyprint?: string;
    pinned_adcs_url?: string;
    instance_id?: string;
    hub_name?: string;
    hub_name_editable?: boolean;
    hub_description?: string;
    hub_topic?: string;
    hub_profile_editable?: boolean;
    hub_role_welcome_editable?: boolean;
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
    slow_mode_observed?: string;
    slow_mode_limited?: string;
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
export const record = (value: unknown): Record<string, unknown> => {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new Error("Invalid API response");
  return value as Record<string, unknown>;
};

export class UnsupportedStatusContract extends Error {}

export function validProductVersion(version: unknown): version is string {
  return typeof version === "string" &&
    /^(?:alpha-\d{1,3}\.\d{1,3}\.\d{1,3}|beta-\d{1,3}\.\d{1,3}(?:\.\d{1,3})?|\d{1,3}\.\d{1,3}\.\d{1,3}(?:-rc\.[1-9]\d{0,2}\+build\.[1-9]\d{0,5})?)$/.test(version);
}

export function hasProductIdentity(server: Record<string, unknown>): boolean {
  return server.product_id === PRODUCT_ID && server.name === PRODUCT_NAME;
}

export function hasStatusIdentity(root: Record<string, unknown>, server: Record<string, unknown>): boolean {
  return root.api_version === STATUS_API_VERSION && hasProductIdentity(server);
}

export function monotonicObservationAge(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0)
    throw new Error("Invalid C++ observation age");
  return value;
}
