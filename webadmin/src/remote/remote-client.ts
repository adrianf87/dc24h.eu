import { remoteSessionLifetimeHeader } from "../lib/remote-status.ts";
import type { Summary } from "../lib/remote-status.ts";

export type Language = "us" | "pl";
type Session = { schema: 1; authenticated: true; mfa: true; mode: "read-only"; csrf: string; expires_in: number };
export type Status = "loading" | "unauthorized" | "authorized" | "forbidden" | "unavailable" | "expired" | "rate-limited";
export type Device = { id: string; name: string; device_type: "singleDevice" | "multiDevice";
  backed_up: boolean; created_at: number; last_used_at: number | null };
export type SummaryRead = { summary: Summary; receivedAt: number; ageAtReceiptMs: number };
export type SessionLifetime = { startedAt: number; deadline: number; fromHeader: boolean };

export const summaryFreshnessMs = 45_000;

export async function call(path: string, init?: RequestInit) {
  const startedAt = performance.now();
  const answer = await fetch("/remote/v1/" + path, {
    credentials: "same-origin", cache: "no-store",
    ...init,
  });
  // Preserve authorization failures from a proxy even if it supplies no JSON.
  if (!answer.ok) {
    void answer.body?.cancel().catch(() => {});
    return { status: answer.status, data: null, startedAt, remainingMs: null };
  }
  const data: unknown = await answer.json();
  const header = answer.headers.get(remoteSessionLifetimeHeader);
  const duration = header && /^[1-9]\d{0,5}$/.test(header) ? Number(header) : null;
  const remainingMs = duration !== null && duration <= 600_000 ? duration : null;
  return { status: answer.status, data, startedAt, remainingMs };
}
export const validSession = (value: unknown): value is Session => {
  if (!value || typeof value !== "object") return false;
  const s = value as Record<string, unknown>;
  return s.schema === 1 && s.authenticated === true && s.mfa === true && s.mode === "read-only" &&
    typeof s.csrf === "string" && /^[0-9a-f]{64}$/.test(s.csrf) &&
    Number.isSafeInteger(s.expires_in) && (s.expires_in as number) > 0 && (s.expires_in as number) <= 600;
};
export function failure(status: number): Status {
  if (status === 403) return "forbidden";
  if (status === 429) return "rate-limited";
  if (status === 401) return "expired";
  return "unavailable";
}
