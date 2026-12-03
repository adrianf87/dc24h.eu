import { ROLE_KEYS } from "./roles.ts";

export const SHARE_SCOPES = ["global", ...ROLE_KEYS] as const;
export type ShareScope = typeof SHARE_SCOPES[number];
type ShareRange = { min_share: string; max_share: string };
export type ShareLimits = Record<ShareScope, ShareRange>;

export function isShareScope(value: string): value is ShareScope {
  return (SHARE_SCOPES as readonly string[]).includes(value);
}

export function isShareBytes(value: unknown): value is string {
  return typeof value === "string" && /^[0-9]{1,19}$/.test(value) && BigInt(value) <= 9223372036854775807n;
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid share limits response");
  return value as Record<string, unknown>;
}

export function parseShareLimits(value: unknown): ShareLimits {
  const data = record(value);
  return Object.fromEntries(SHARE_SCOPES.map(scope => {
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
