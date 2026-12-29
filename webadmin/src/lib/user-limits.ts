import { counter, isUint64Decimal } from "./dashboard.ts";
import { ROLE_KEYS } from "./roles.ts";
import type { RoleKey } from "./roles.ts";
import type { Copy } from "../languages/us";

export const LIMIT_SCOPES = ["global", ...ROLE_KEYS] as const;
export type LimitScope = typeof LIMIT_SCOPES[number];
type ShareRange = { min_share: string; max_share: string };
export type ShareLimits = Record<LimitScope, ShareRange>;
export type UserLimits = Record<LimitScope, number>;
export type UserLimitOverrides = Partial<UserLimits>;
export type UserLimitConfiguration = { defaults: UserLimits; global_cli_ceiling: boolean };
type CapacitySlots = { maximum: number; reserved: number; available: number };
type DenialCounter = { total: string; last_minute: string };
type CapacityDenials = {
  connections: DenialCounter; sessions: DenialCounter; global: DenialCounter; role_changes: DenialCounter;
  welcome_output?: DenialCounter; pending_logins?: DenialCounter; tls_handshakes?: DenialCounter;
  roles: Record<RoleKey, DenialCounter>;
};
type CapacityPressure = { threshold_percent: number; sessions_seconds: string; global_seconds: string };
type CapacityOutput = { per_client_bytes: number; total_bytes: number; queued_bytes: number };
type CapacityTransports = { adc: number; adcs: number };
type CapacityNegotiation = { pending_logins: CapacitySlots; tls_handshakes?: CapacitySlots };
type CapacityAdmission = {
  paused: "rate" | "descriptors" | "resources" | null;
  descriptor_pauses: string;
  resource_pauses: string;
  descriptor_limit?: string;
};
export type UserCapacityUsage = {
  sessions: CapacitySlots; global: CapacitySlots; roles: Record<RoleKey, CapacitySlots>;
  applied_revision?: string;
  denials?: CapacityDenials;
  pressure?: CapacityPressure;
  output?: CapacityOutput;
  transports?: CapacityTransports;
  negotiation?: CapacityNegotiation;
  admission?: CapacityAdmission;
};

const MAX_USERS = 65535;

export function isLimitScope(value: string): value is LimitScope {
  return (LIMIT_SCOPES as readonly string[]).includes(value);
}

export function isShareBytes(value: unknown): value is string {
  return typeof value === "string" && /^[0-9]{1,19}$/.test(value) && BigInt(value) <= 9223372036854775807n;
}

export function isUserLimitCount(value: unknown): value is string {
  return typeof value === "string" && /^[0-9]{1,5}$/.test(value) && Number(value) <= MAX_USERS;
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid user settings response");
  return value as Record<string, unknown>;
}

export function parseShareLimits(value: unknown): ShareLimits {
  const data = record(value);
  return Object.fromEntries(LIMIT_SCOPES.map(scope => {
    const { min_share, max_share } = record(data[scope]);
    if (!isShareBytes(min_share) || !isShareBytes(max_share)) throw Error("Invalid share range");
    return [scope, { min_share, max_share }];
  })) as ShareLimits;
}

export function parseShareLimitsResult(value: unknown) {
  const data = record(value);
  if (typeof data.editable !== "boolean") throw Error("Invalid share limits response");
  return { limits: parseShareLimits(data.limits), editable: data.editable };
}

export function parseUserLimits(value: unknown): UserLimits {
  const data = record(value);
  return Object.fromEntries(LIMIT_SCOPES.map(scope =>
    [scope, userCount(data[scope], scope === "global" ? 1 : 0)])) as UserLimits;
}

function userCount(value: unknown, minimum = 0): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value > MAX_USERS || value < minimum)
    throw Error("Invalid user count");
  return value;
}

export function parseUserLimitOverrides(value: unknown): UserLimitOverrides {
  const data = record(value);
  return Object.fromEntries(LIMIT_SCOPES.filter(scope => Object.hasOwn(data, scope)).map(scope =>
    [scope, userCount(data[scope], scope === "global" ? 1 : 0)]));
}

export function parseUserLimitConfiguration(value: unknown): UserLimitConfiguration {
  const { defaults, global_cli_ceiling } = record(value);
  if (typeof global_cli_ceiling !== "boolean") throw Error("Invalid user limit configuration");
  return { defaults: parseUserLimits(defaults), global_cli_ceiling };
}

export function previewUserLimit(scope: LimitScope, requested: number, limits: UserLimits,
                                 configuration: UserLimitConfiguration, capacity: UserCapacityUsage) {
  const sessionLimit = capacity.sessions.maximum;
  const global = scope === "global";
  const selectedGlobal = global ? requested : limits.global;
  const cliLimit = configuration.global_cli_ceiling ? configuration.defaults.global : MAX_USERS;
  const globalMaximum = Math.min(selectedGlobal, cliLimit, sessionLimit);
  const reserved = global ? capacity.global.reserved : capacity.roles[scope].reserved;
  const maximum = global || requested === 0 ? globalMaximum : Math.min(requested, globalMaximum);
  const available = Math.max(0, Math.min(maximum - reserved, globalMaximum - capacity.global.reserved));
  const ceiling = global
    ? globalMaximum < selectedGlobal && (sessionLimit <= cliLimit ? "sessions" : "cli")
    : requested > globalMaximum && "global";
  return { maximum, available, belowReservations: maximum < reserved, ceiling } as const;
}

function parseCapacitySlots(value: unknown, sharedAvailable = MAX_USERS): CapacitySlots {
  const data = record(value);
  const maximum = userCount(data.maximum, 1);
  const reserved = userCount(data.reserved);
  const available = userCount(data.available);
  if (available !== Math.min(sharedAvailable, Math.max(0, maximum - reserved))) throw Error("Invalid user slot availability");
  return { maximum, reserved, available };
}

function parseDenialCounter(value: unknown): DenialCounter {
  const { total, last_minute } = record(value);
  if (!isUint64Decimal(total) || !isUint64Decimal(last_minute) || BigInt(last_minute) > BigInt(total))
    throw Error("Invalid capacity denial counter");
  return { total, last_minute };
}

function parseCapacityDenials(value: unknown): CapacityDenials {
  const data = record(value);
  const roles = record(data.roles);
  return {
    connections: parseDenialCounter(data.connections),
    sessions: parseDenialCounter(data.sessions),
    global: parseDenialCounter(data.global),
    role_changes: parseDenialCounter(data.role_changes),
    ...(data.welcome_output === undefined ? {} : { welcome_output: parseDenialCounter(data.welcome_output) }),
    ...(data.pending_logins === undefined ? {} : { pending_logins: parseDenialCounter(data.pending_logins) }),
    ...(data.tls_handshakes === undefined ? {} : { tls_handshakes: parseDenialCounter(data.tls_handshakes) }),
    roles: Object.fromEntries(ROLE_KEYS.map(role => [role, parseDenialCounter(roles[role])])) as Record<RoleKey, DenialCounter>,
  };
}

function parseCapacityOutput(value: unknown): CapacityOutput {
  const data = record(value);
  const per_client_bytes = counter(data.per_client_bytes);
  const total_bytes = counter(data.total_bytes);
  const queued_bytes = counter(data.queued_bytes);
  if (!per_client_bytes || per_client_bytes > total_bytes || queued_bytes > total_bytes)
    throw Error("Invalid output queue capacity");
  return { per_client_bytes, total_bytes, queued_bytes };
}

function parseCapacityPressure(value: unknown): CapacityPressure {
  const { threshold_percent, global_seconds, sessions_seconds } = record(value);
  if (typeof threshold_percent !== "number" || !Number.isInteger(threshold_percent) ||
      threshold_percent < 1 || threshold_percent > 100 || !isUint64Decimal(global_seconds) ||
      !isUint64Decimal(sessions_seconds)) throw Error("Invalid capacity pressure");
  return { threshold_percent, global_seconds, sessions_seconds };
}

function parseCapacityTransports(value: unknown, sessions: CapacitySlots): CapacityTransports {
  const data = record(value);
  const adc = userCount(data.adc);
  const adcs = userCount(data.adcs);
  if (adc + adcs !== sessions.reserved) throw Error("Invalid session transport counts");
  return { adc, adcs };
}

function parseCapacityNegotiation(value: unknown, sessions: CapacitySlots, adcs?: number): CapacityNegotiation {
  const data = record(value);
  const pendingLogins = parseCapacitySlots(data.pending_logins);
  if (pendingLogins.reserved > Math.min(pendingLogins.maximum, sessions.reserved))
    throw Error("Invalid pending login capacity");
  if (data.tls_handshakes === undefined) return { pending_logins: pendingLogins };
  const tlsHandshakes = parseCapacitySlots(data.tls_handshakes);
  if (tlsHandshakes.maximum > Math.min(sessions.maximum, pendingLogins.maximum) ||
      tlsHandshakes.reserved > Math.min(tlsHandshakes.maximum, pendingLogins.reserved, adcs ?? MAX_USERS))
    throw Error("Invalid TLS handshake capacity");
  return { pending_logins: pendingLogins, tls_handshakes: tlsHandshakes };
}

function parseCapacityAdmission(value: unknown): CapacityAdmission {
  const { paused, descriptor_pauses, resource_pauses, descriptor_limit } = record(value);
  if ((paused !== null && paused !== "rate" && paused !== "descriptors" && paused !== "resources") ||
      !isUint64Decimal(descriptor_pauses) || !isUint64Decimal(resource_pauses) ||
      (descriptor_limit !== undefined && !isUint64Decimal(descriptor_limit)))
    throw Error("Invalid listening capacity");
  return { paused, descriptor_pauses, resource_pauses, ...(descriptor_limit === undefined ? {} : { descriptor_limit }) };
}

export function admissionNotice(capacity: UserCapacityUsage, copy: Copy): string | undefined {
  const admission = capacity.admission;
  if (admission?.paused === "rate") return copy.capacityRatePause;
  if (admission?.paused === "descriptors") return copy.capacityDescriptorPause;
  if (admission?.paused === "resources") return copy.capacityResourcePause;
  if (admission?.descriptor_limit !== undefined && BigInt(admission.descriptor_limit) <= BigInt(capacity.sessions.maximum))
    return copy.capacityDescriptorShortfall;
  return undefined;
}

export function parseUserCapacityUsage(value: unknown): UserCapacityUsage {
  const data = record(value);
  const sessions = parseCapacitySlots(data.sessions);
  const global = parseCapacitySlots(data.global);
  const roles = record(data.roles);
  const transports = data.transports === undefined ? undefined : parseCapacityTransports(data.transports, sessions);
  if (data.applied_revision !== undefined && !isUint64Decimal(data.applied_revision))
    throw Error("Invalid applied user limit revision");
  return {
    sessions, global, roles: Object.fromEntries(ROLE_KEYS.map(role =>
      [role, parseCapacitySlots(roles[role], global.available)])) as Record<RoleKey, CapacitySlots>,
    ...(data.applied_revision === undefined ? {} : { applied_revision: data.applied_revision }),
    ...(data.denials === undefined ? {} : { denials: parseCapacityDenials(data.denials) }),
    ...(data.pressure === undefined ? {} : { pressure: parseCapacityPressure(data.pressure) }),
    ...(data.output === undefined ? {} : { output: parseCapacityOutput(data.output) }),
    ...(transports === undefined ? {} : { transports }),
    ...(data.negotiation === undefined ? {} : { negotiation: parseCapacityNegotiation(data.negotiation, sessions, transports?.adcs) }),
    ...(data.admission === undefined ? {} : { admission: parseCapacityAdmission(data.admission) }),
  };
}

export function parseUserLimitsResult(value: unknown) {
  const data = record(value);
  if (typeof data.editable !== "boolean" || (data.revision !== undefined && !isUint64Decimal(data.revision)))
    throw Error("Invalid user limits response");
  return { limits: parseUserLimits(data.limits), editable: data.editable,
    ...(data.overrides === undefined ? {} : { overrides: parseUserLimitOverrides(data.overrides) }),
    ...(data.configuration === undefined ? {} : { configuration: parseUserLimitConfiguration(data.configuration) }),
    ...(data.revision === undefined ? {} : { revision: data.revision }) };
}
