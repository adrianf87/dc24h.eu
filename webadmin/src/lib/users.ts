import { ROLE_KEYS } from "./roles.ts";
import type { PermissionKey, RoleKey, RolesSnapshot } from "./roles.ts";

export interface HubUser {
  session: string;
  sid: string;
  nickname: string;
  transport: "adc" | "adcs";
  role: RoleKey;
  public_muted: boolean;
  private_muted: boolean;
}

export interface HubUsersDirectory {
  schema: 1;
  truncated: boolean;
  users: HubUser[];
  moderation_instance?: string;
}

type SessionFilterFields = Pick<HubUser, "nickname" | "transport" | "role"> & { sid?: string };

export interface SessionFilter {
  query: string;
  transport: HubUser["transport"] | "";
  role: RoleKey | "";
}

export const emptySessionFilter: SessionFilter = { query: "", transport: "", role: "" };

export function filterSessions<T extends SessionFilterFields>(users: readonly T[], filter: SessionFilter): readonly T[] {
  const query = filter.query.trim().normalize("NFC").toLowerCase();
  if (!query && !filter.transport && !filter.role) return users;
  return users.filter(user =>
    (!filter.transport || user.transport === filter.transport) &&
    (!filter.role || user.role === filter.role) &&
    (!query || user.nickname.toLowerCase().includes(query) || user.sid?.toLowerCase().includes(query)));
}

export type SessionDecision = "allowed" | "missing_permission" | "not_lower";

// 64 rows with JSON-escaped 64-byte nicknames can exceed the status response limit.
export const MAX_USERS_RESPONSE_BYTES = 20 * 1024;

const sessionId = /^[1-9]\d{0,19}$/;
const sidText = /^[A-Z2-7]{4}$/;
const uint64Max = 18446744073709551615n;
const invalidNicknameCharacter = /[\u0000-\u0020\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid user directory");
  return value as Record<string, unknown>;
}

function nickname(value: unknown): string {
  if (typeof value !== "string" || !value || new TextEncoder().encode(value).length > 64 ||
      invalidNicknameCharacter.test(value) || value !== value.normalize("NFC")) {
    throw new Error("Invalid user directory");
  }
  return value;
}

function session(value: unknown): string {
  if (typeof value !== "string" || !sessionId.test(value) || BigInt(value) > uint64Max) throw new Error("Invalid user directory");
  return value;
}

export function parseHubUsers(value: unknown): HubUsersDirectory {
  const root = record(value);
  if (root.schema !== 1 || typeof root.truncated !== "boolean" || !Array.isArray(root.users) || root.users.length > 64) {
    throw new Error("Invalid user directory");
  }
  const sessions = new Set<string>();
  const sids = new Set<string>();
  const users = root.users.map((item) => {
    const row = record(item);
    const role = ROLE_KEYS.find(key => key === row.role);
    if (typeof row.sid !== "string" || !sidText.test(row.sid) ||
        (row.transport !== "adc" && row.transport !== "adcs") || !role ||
        typeof row.public_muted !== "boolean" || typeof row.private_muted !== "boolean") {
      throw new Error("Invalid user directory");
    }
    const user: HubUser = {
      session: session(row.session),
      sid: row.sid,
      nickname: nickname(row.nickname),
      transport: row.transport,
      role,
      public_muted: row.public_muted,
      private_muted: row.private_muted,
    };
    if (sessions.has(user.session) || sids.has(user.sid)) throw new Error("Invalid user directory");
    sessions.add(user.session);
    sids.add(user.sid);
    return user;
  });
  const instance = root.moderation_instance;
  if (instance !== undefined && (typeof instance !== "string" || !/^[a-f0-9]{32}$/.test(instance)))
    throw new Error("Invalid moderation instance");
  return { schema: 1, truncated: root.truncated, users, ...(instance === undefined ? {} : { moderation_instance: instance }) };
}

// Same lower-role rule as security::moderate for a session target. This preview
// cannot see whether the selected role owns the row, so self-target stays unchecked.
export function decideSession(actor: RoleKey, target: RoleKey, operation: "kick" | "mute" | "unmute", roles: RolesSnapshot): SessionDecision {
  const permission: PermissionKey = operation === "kick" ? "users.kick" : "users.mute";
  const actorRow = roles.catalog.find((item) => item.key === actor);
  const targetRow = roles.catalog.find((item) => item.key === target);
  if (!actorRow || !targetRow || !actorRow.permissions.includes(permission)) return "missing_permission";
  if (actorRow.rank <= targetRow.rank) return "not_lower";
  return "allowed";
}
