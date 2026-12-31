// Fixed, non-personal security-event projection for the local-only gateway.
// Never accept a raw request, actor identifier, cookie, proof or OTP here.
export const remoteAuditEvents = [
  "login_ok", "login_refused", "mfa_ok", "mfa_refused", "logout",
  "session_revoked", "route_refused", "api_unavailable",
  "passkey_enrolled", "passkey_enroll_refused", "passkey_login_ok", "passkey_login_refused",
  "passkey_device_renamed", "passkey_revoke_intent", "passkey_revoked",
  "passkey_enroll_intent", "passkey_recovery_intent", "passkey_recovered",
  "rate_limiter_unavailable", "rate_limited",
] as const;

export type RemoteEvent = typeof remoteAuditEvents[number];
const allowed: ReadonlySet<string> = new Set(remoteAuditEvents);
const firstExtendedYear = Date.UTC(10_000, 0, 1);

export function remoteAuditTimestamp(event: RemoteEvent, milliseconds: number): string {
  if (!allowed.has(event) || !Number.isSafeInteger(milliseconds) ||
    milliseconds < 0 || milliseconds >= firstExtendedYear)
    throw new Error("Invalid local audit event");
  return new Date(milliseconds).toISOString();
}

export function remoteAuditRecord(event: RemoteEvent, milliseconds: number): string {
  const at = remoteAuditTimestamp(event, milliseconds);
  return JSON.stringify({ schema: 1, component: "remote-gateway", event, at }) + "\n";
}
