import { ROLE_KEYS, type RoleKey } from "./roles.ts";

export const MESSAGE_ACTION_LIMIT = 16;
export const MESSAGE_BYTE_LIMIT = 1024;
export const MESSAGE_INTERVAL_MIN = 10;
export const MESSAGE_INTERVAL_MAX = 604800;
const MAX_TEMPLATE_WARNINGS = 24;
export const messageFlags = {
  private: 2, login: 4, help: 8, inline: 16, variables: 32, broadcast: 64,
  paused: 128, optionalBroadcast: 256, topic: 512,
} as const;
const flagMask = Object.values(messageFlags).reduce((mask, flag) => mask | flag, 0);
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
      ((interval_seconds !== 0 || (flags & (messageFlags.optionalBroadcast | messageFlags.topic))) &&
        !(flags & messageFlags.broadcast))) throw Error("Invalid message action");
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

const warningCodes = [
  "substitution_disabled", "malformed_variable", "unknown_variable", "sender_variable",
  "broadcast_variable", "timer_variable", "topic_variable", "source_unavailable", "broadcast_fallback",
] as const;
const warningFields = ["sender", "text", "source"] as const;

export function parseMessageActionCheck(value: unknown) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid message template check");
  const { command, warnings, truncated } = value as Record<string, unknown>;
  if (!messageCommand(command) || command !== command.toLowerCase() || typeof truncated !== "boolean" ||
      !Array.isArray(warnings) || warnings.length > MAX_TEMPLATE_WARNINGS) throw Error("Invalid message template check");
  const parsed = warnings.map((warning: unknown) => {
    if (!warning || typeof warning !== "object" || Array.isArray(warning)) throw Error("Invalid template warning");
    const entry = warning as Record<string, unknown>;
    const code = warningCodes.find(option => option === entry.code);
    const field = warningFields.find(option => option === entry.field);
    if (!code || !field || typeof entry.variable !== "string" ||
        !/^[a-zA-Z0-9_]{0,32}$/.test(entry.variable)) throw Error("Invalid template warning");
    const country = entry.country;
    if (country !== undefined && (field !== "text" || typeof country !== "string" || !/^[A-Z]{2}$/.test(country))) {
      throw Error("Invalid template warning country");
    }
    return { code, field, variable: entry.variable, ...(country === undefined ? {} : { country }) };
  });
  if ((truncated && parsed.length !== MAX_TEMPLATE_WARNINGS) ||
      new Set(parsed.map(entry => `${entry.field}/${entry.country ?? ""}/${entry.code}/${entry.variable}`)).size !== parsed.length) {
    throw Error("Invalid template warnings");
  }
  return { command, warnings: parsed, truncated };
}
