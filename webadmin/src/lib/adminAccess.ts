import {ACCOUNT_ROLES} from "./roles";
import type {AccountRole} from "./roles";

let grant = "";
let session = "";
let csrf = "";
let expiresAt = 0;
let actor: {id: string; role: AccountRole} | null = null;

export function setAdminAccess(value: {grant: string; session: string; csrf: string; expires_in: number; actor?: {id: string; role: AccountRole}}, requestedAt: number) {
  const nextGrant = /^[0-9a-f]{64}$/.test(value.grant) ? value.grant : "";
  const nextSession = /^[0-9a-f]{32}$/.test(value.session) ? value.session : "";
  const nextCsrf = /^[0-9a-f]{64}$/.test(value.csrf) && value.csrf !== nextGrant ? value.csrf : "";
  if (!nextGrant || !nextSession || !nextCsrf) {
    clearAdminGrant();
    return;
  }
  grant = nextGrant;
  session = nextSession;
  csrf = nextCsrf;
  expiresAt = requestedAt + value.expires_in * 1000;
  actor = value.actor && /^[1-9]\d{0,18}$/.test(value.actor.id) && (ACCOUNT_ROLES as readonly string[]).includes(value.actor.role)
    ? {id: value.actor.id, role: value.actor.role}
    : null;
}

export function clearAdminGrant() {
  grant = "";
  session = "";
  csrf = "";
  expiresAt = 0;
  actor = null;
}

export function adminActor() {
  return Date.now() < expiresAt ? actor : null;
}

export function adminGrantExpiresAt() {
  return expiresAt;
}

export function adminHeaders(): Record<string, string> {
  if (!grant || Date.now() >= expiresAt) return {};
  return {
    "X-DC24H-Admin-Grant": grant,
    "X-DC24H-Session": session,
    "X-DC24H-Csrf": csrf,
  };
}
