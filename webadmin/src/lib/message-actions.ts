import { ROLE_KEYS, type RoleKey } from "./roles.ts";

export const MESSAGE_ACTION_LIMIT = 16;
export const MESSAGE_BYTE_LIMIT = 1024;
export const MESSAGE_INTERVAL_MIN = 10;
export const MESSAGE_INTERVAL_MAX = 604800;
export const messageFlags = {
  private: 2, login: 4, help: 8, inline: 16, variables: 32, broadcast: 64,
} as const;
const flagMask = 126;
const encoder = new TextEncoder();
const controls = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;

export type MessageAction = {
  command: string;
  definition: string;
  description: string;
  sender: string;
  minimum: RoleKey;
  maximum: RoleKey;
  flags: number;
  interval_seconds: number;
};

export function messageCommand(value: unknown): value is string {
  return typeof value === "string" && /^[+!][a-z0-9_-]{1,31}$/i.test(value);
}

export function messageActionText(value: unknown, limit: number, multiline = false): value is string {
  return typeof value === "string" && !controls.test(multiline ? value.replaceAll("\n", "") : value) &&
    value.normalize("NFC") === value && encoder.encode(value).length <= limit;
}

export function messageRevision(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

export function messageRole(value: unknown): value is RoleKey {
  return typeof value === "string" && (ROLE_KEYS as readonly string[]).includes(value);
}

export function messageInterval(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) &&
    (value === 0 || (value >= MESSAGE_INTERVAL_MIN && value <= MESSAGE_INTERVAL_MAX));
}

export function messageFlagMask(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= flagMask && (value & 1) === 0;
}

export function messageFilename(value: string) {
  const name = value.startsWith("%[CFG]/") ? value.slice(7) : value;
  return name.length <= 120 && !name.startsWith(".") && !name.includes("..") &&
    /^[A-Za-z0-9._-]+\.txt$/.test(name.replace("%[CC]", "XX"));
}

function parseMessageAction(value: unknown): MessageAction {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid message action");
  const { command, definition, description, sender, minimum, maximum, flags, interval_seconds } = value as Record<string, unknown>;
  if (!messageCommand(command) || command !== command.toLowerCase() ||
      !messageActionText(definition, MESSAGE_BYTE_LIMIT, true) || !definition ||
      !messageActionText(description, 160) || !messageActionText(sender, 64) ||
      !messageRole(minimum) || !messageRole(maximum) || ROLE_KEYS.indexOf(minimum) > ROLE_KEYS.indexOf(maximum) ||
      !messageFlagMask(flags) || !messageInterval(interval_seconds) ||
      (!(flags & messageFlags.inline) && !messageFilename(definition)) ||
      (interval_seconds !== 0 && !(flags & messageFlags.broadcast))) throw Error("Invalid message action");
  return { command, definition, description, sender, minimum, maximum, flags, interval_seconds };
}

export function parseMessageActions(value: unknown) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid message actions");
  const { rules, editable, revision, unavailable } = value as Record<string, unknown>;
  if (!Array.isArray(rules) || rules.length > MESSAGE_ACTION_LIMIT || typeof editable !== "boolean" ||
      !messageRevision(revision)) throw Error("Invalid message actions");
  const parsed = rules.map(parseMessageAction);
  const commands = new Set(parsed.map(rule => rule.command));
  if (commands.size !== parsed.length || !Array.isArray(unavailable) || unavailable.length > parsed.length ||
      !unavailable.every(command => messageCommand(command) && commands.has(command))) throw Error("Invalid message action list");
  return { rules: parsed, editable, revision, unavailable: unavailable as string[] };
}
