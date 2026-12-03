import { ROLE_KEYS } from "./roles.ts";

export const LIMIT_SCOPES = ["global", ...ROLE_KEYS] as const;
export type LimitScope = typeof LIMIT_SCOPES[number];
type ShareRange = { min_share: string; max_share: string };
export type ShareLimits = Record<LimitScope, ShareRange>;
export type UserLimits = Record<LimitScope, number>;

export function isLimitScope(value: string): value is LimitScope {
  return (LIMIT_SCOPES as readonly string[]).includes(value);
}

export function isShareBytes(value: unknown): value is string {
  return typeof value === "string" && /^[0-9]{1,19}$/.test(value) && BigInt(value) <= 9223372036854775807n;
}

export function isUserLimitCount(value: unknown): value is string {
  return typeof value === "string" && /^[0-9]{1,5}$/.test(value) && Number(value) <= 65535;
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
  return Object.fromEntries(LIMIT_SCOPES.map(scope => {
    const maximum = data[scope];
    if (typeof maximum !== "number" || !Number.isInteger(maximum) || maximum > 65535 || maximum < (scope === "global" ? 1 : 0))
      throw Error("Invalid maximum user count");
    return [scope, maximum];
  })) as UserLimits;
}

export function parseUserLimitsResult(value: unknown) {
  const data = record(value);
  if (typeof data.editable !== "boolean") throw Error("Invalid user limits response");
  return { limits: parseUserLimits(data.limits), editable: data.editable };
}
