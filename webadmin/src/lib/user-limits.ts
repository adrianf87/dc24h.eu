import { ROLE_KEYS } from "./roles.ts";
import type { RoleKey } from "./roles.ts";

export const LIMIT_SCOPES = ["global", ...ROLE_KEYS] as const;
export type LimitScope = typeof LIMIT_SCOPES[number];
type ShareRange = { min_share: string; max_share: string };
export type ShareLimits = Record<LimitScope, ShareRange>;
export type UserLimits = Record<LimitScope, number>;
export type UserLimitOverrides = Partial<UserLimits>;
type CapacitySlots = { maximum: number; reserved: number; available: number };
export type UserCapacityUsage = { sessions: CapacitySlots; global: CapacitySlots; roles: Record<RoleKey, CapacitySlots> };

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

function parseCapacitySlots(value: unknown, sharedAvailable = MAX_USERS): CapacitySlots {
  const data = record(value);
  const maximum = userCount(data.maximum, 1);
  const reserved = userCount(data.reserved);
  const available = userCount(data.available);
  if (available !== Math.min(sharedAvailable, Math.max(0, maximum - reserved))) throw Error("Invalid user slot availability");
  return { maximum, reserved, available };
}

export function parseUserCapacityUsage(value: unknown): UserCapacityUsage {
  const data = record(value);
  const sessions = parseCapacitySlots(data.sessions);
  const global = parseCapacitySlots(data.global);
  const roles = record(data.roles);
  return { sessions, global, roles: Object.fromEntries(ROLE_KEYS.map(role =>
    [role, parseCapacitySlots(roles[role], global.available)])) as Record<RoleKey, CapacitySlots> };
}

export function parseUserLimitsResult(value: unknown) {
  const data = record(value);
  if (typeof data.editable !== "boolean") throw Error("Invalid user limits response");
  return { limits: parseUserLimits(data.limits), editable: data.editable,
    ...(data.overrides === undefined ? {} : { overrides: parseUserLimitOverrides(data.overrides) }) };
}
