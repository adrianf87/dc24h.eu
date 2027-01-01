import { ROLE_KEYS } from "./roles.ts";
import type { RoleKey } from "./roles.ts";

export const MAX_ROLE_WELCOME_BYTES = 1024;
const encoder = new TextEncoder();

export function isWelcomeRole(value: unknown): value is RoleKey {
  return typeof value === "string" && (ROLE_KEYS as readonly string[]).includes(value);
}

export function isRoleWelcomeText(value: unknown): value is string {
  return typeof value === "string" && value.length <= MAX_ROLE_WELCOME_BYTES &&
    !/[\p{Cc}\p{Cs}\p{Zl}\p{Zp}\u202a-\u202e\ufeff]/u.test(value) &&
    value.normalize("NFC") === value && encoder.encode(value).length <= MAX_ROLE_WELCOME_BYTES;
}

export function parseRoleWelcome(value: unknown) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid role welcome");
  const { role, message, editable } = value as Record<string, unknown>;
  if (!isWelcomeRole(role) || typeof editable !== "boolean" ||
      (message !== null && (!isRoleWelcomeText(message) || message === ""))) {
    throw Error("Invalid role welcome");
  }
  return { role, message, editable };
}
