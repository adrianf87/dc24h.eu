import type { PasskeyCeremonies } from "./remote-webauthn.ts";
import type { PasskeyStore } from "./remote-passkeys.ts";
import type { RemoteRateLimitStore } from "./remote-rate-limit-store.ts";
import type { IncidentJournalSink } from "./remote-observability.ts";
import type { RemoteEvent } from "./remote-audit.ts";
import type { upstream } from "./remote-gateway-http.ts";

export type Credentials = { socket: string; token: string };
export type UpstreamPath = "/api/v1/admin/access" | "/api/v1/management" | "/api/v1/status";
export type RemoteUpstreamGrant = Pick<Session, "grant" | "apiSession" | "apiCsrf">;
export type RemoteTransport = (path: UpstreamPath, method: "GET" | "POST", body?: string,
  session?: RemoteUpstreamGrant) => Promise<unknown>;
export interface RemoteOptions {
  origin: string;
  now?: () => number;
  // Non-sensitive outcome correlation only. Never pass account, cookie,
  // endpoint body, CSRF, upstream grant or token to this observer.
  diagnostic?: (requestId: string, outcome: "ok" | "refused" | "unavailable") => void;
  audit?: (event: RemoteEvent) => void;
  // The local operator can require synchronous durable writes before login.
  // A promise-based best-effort sink never satisfies strict audit mode.
  strictAudit?: boolean;
  auditHealthy?: () => boolean;
  // Optional disposable redacted timeline; never grants access to raw audit.
  incidentJournal?: IncidentJournalSink;
  // No login session can be created without an explicitly configured second factor.
  mfaVerify?: (actor: string, code: string, at: number) => boolean;
  // Only the isolated local gateway passes this pair, never Vite or the public API.
  passkeys?: { store: PasskeyStore; ceremonies: PasskeyCeremonies };
  // Production uses a private durable HMAC-keyed catalog across restarts.
  rateLimits?: RemoteRateLimitStore;
  // Optional in-process transport override for deterministic, socket-free tests.
  upstream?: typeof upstream;
}
export type Session = {
  mfaVerified: true;
  actor: string;
  grant: string;
  apiSession: string;
  apiCsrf: string;
  csrf: string;
  created: number;
  used: number;
  pendingLogouts: number;
  passkeyEpoch: number;
};
export type LoginCeremony = { issued: number; expires: number; previousKey: string | null };
export type Challenge = LoginCeremony & { token: string };
export type PasskeyPending = LoginCeremony & { actor: string; session: Session; challenge: string; csrf: string };
export type Budget = { count: number; starts: number };
