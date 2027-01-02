import { ROLE_KEYS, type RoleKey } from "./roles.ts";
import { isUint64Decimal } from "./dashboard.ts";

export const MESSAGE_ACTION_LIMIT = 16;
export const MESSAGE_BYTE_LIMIT = 1024;
export const MESSAGE_ACTION_IMPORT_LIMIT = 4096;
export const MESSAGE_RENDER_LIMIT = 4096;
export const MESSAGE_INTERVAL_MIN = 10;
export const MESSAGE_INTERVAL_MAX = 604800;
export const MESSAGE_SCHEDULE_DAYS = ["MO", "TU", "WE", "TH", "FR", "SA", "SU"] as const;
const MAX_TEMPLATE_WARNINGS = 24;
export const messageFlags = {
  private: 2, login: 4, help: 8, inline: 16, variables: 32, broadcast: 64,
  paused: 128, optionalBroadcast: 256, topic: 512, localizedBroadcast: 1024,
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
  schedule_window?: string;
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

export function messageCountryCode(value: unknown): value is string {
  return typeof value === "string" && /^[A-Z]{2}$/.test(value);
}

export function messageRole(value: unknown): value is RoleKey {
  return typeof value === "string" && (ROLE_KEYS as readonly string[]).includes(value);
}

export function messageInterval(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) &&
    (value === 0 || (value >= MESSAGE_INTERVAL_MIN && value <= MESSAGE_INTERVAL_MAX));
}

export function messageScheduleWindow(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 32) return false;
  const [hours, days, extra] = value.split("@");
  if (extra !== undefined || !/^(?:[01][0-9]|2[0-3]):[0-5][0-9]-(?:[01][0-9]|2[0-3]):[0-5][0-9]$/.test(hours) ||
      hours.slice(0, 5) === hours.slice(6)) return false;
  if (days === undefined) return true;
  const codes = days.split(",");
  return codes.every(code => (MESSAGE_SCHEDULE_DAYS as readonly string[]).includes(code)) &&
    new Set(codes).size === codes.length;
}

export function messageFlagMask(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= flagMask && (value & 1) === 0;
}

export function messageFilename(value: string) {
  const name = value.startsWith("%[CFG]/") ? value.slice(7) : value;
  return name.length <= 120 && !name.startsWith(".") && !name.includes("..") &&
    /^[A-Za-z0-9._-]+\.txt$/.test(name.replace("%[CC]", "XX"));
}

export function messageDeliveryValid(flags: number, definition: string, interval: number) {
  if ((interval !== 0 || (flags & (messageFlags.optionalBroadcast | messageFlags.topic | messageFlags.localizedBroadcast))) &&
      !(flags & messageFlags.broadcast)) return false;
  return !(flags & messageFlags.localizedBroadcast) || (!(flags & messageFlags.inline) && definition.includes("%[CC]"));
}

function parseMessageAction(value: unknown): MessageAction {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid message action");
  const { command, definition, description, sender, minimum, maximum, flags, interval_seconds, schedule_window } =
    value as Record<string, unknown>;
  if (!messageCommand(command) || command !== command.toLowerCase() ||
      !messageActionText(definition, MESSAGE_BYTE_LIMIT, true) || !definition ||
      !messageActionText(description, 160) || !messageActionText(sender, 64) ||
      !messageRole(minimum) || !messageRole(maximum) || ROLE_KEYS.indexOf(minimum) > ROLE_KEYS.indexOf(maximum) ||
      !messageFlagMask(flags) || !messageInterval(interval_seconds) ||
      (schedule_window !== undefined && (!interval_seconds || !messageScheduleWindow(schedule_window))) ||
      (!(flags & messageFlags.inline) && !messageFilename(definition)) ||
      !messageDeliveryValid(flags, definition, interval_seconds)) throw Error("Invalid message action");
  return { command, definition, description, sender, minimum, maximum, flags, interval_seconds,
    ...(schedule_window === undefined ? {} : { schedule_window }) };
}

export function parseMessageActionImport(text: string): MessageAction {
  if (encoder.encode(text).length > MESSAGE_ACTION_IMPORT_LIMIT) throw Error("Message action JSON is too large");
  const value: unknown = JSON.parse(text);
  const rule = parseMessageAction(value);
  if (Object.keys(value as object).length !== Object.keys(rule).length) throw Error("Invalid message action fields");
  return rule;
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

function parseMessageSource(value: unknown) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid message source");
  const { kind, available, countries } = value as Record<string, unknown>;
  if ((kind !== "inline" && kind !== "file" && kind !== "country_files") || typeof available !== "boolean" ||
      !Array.isArray(countries) || countries.length > 676 ||
      !countries.every(messageCountryCode) ||
      new Set(countries).size !== countries.length || (kind === "inline" && !available) ||
      (kind === "country_files" ? available !== (countries.length > 0) : countries.length !== 0)) {
    throw Error("Invalid message source");
  }
  return { kind, available, countries: countries as string[] };
}

export function parseMessageActionCheck(value: unknown) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid message template check");
  const { command, warnings, truncated, source } = value as Record<string, unknown>;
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
  return { command, warnings: parsed, truncated, ...(source === undefined ? {} : { source: parseMessageSource(source) }) };
}

const actionTriggers = ["manual", "login", "help", "topic_change", "timer", "timer_requested"] as const;
const sourceStates = ["available", "partial", "unavailable"] as const;
const deliveryFailures = ["missing_source", "invalid_message", "chat_policy", "output_rejected"] as const;

function safeCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function parseLastRun(value: unknown) {
  if (value === null) return null;
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid message action run");
  const { trigger, seconds_ago, eligible, queued, failures, completed } = value as Record<string, unknown>;
  const observed = actionTriggers.find(item => item === trigger);
  if (!observed || !safeCount(seconds_ago) || !safeCount(eligible) || !safeCount(queued) || queued > eligible) {
    throw Error("Invalid message action run");
  }
  const details: Partial<Record<typeof deliveryFailures[number], number>> = {};
  let unaccounted = eligible - queued;
  if (typeof completed !== "boolean" || !failures || typeof failures !== "object" || Array.isArray(failures)) {
    throw Error("Invalid message action results");
  }
  for (const [reason, count] of Object.entries(failures)) {
    const key = deliveryFailures.find(item => reason === item);
    if (!key || !safeCount(count) || count === 0 || count > unaccounted) throw Error("Invalid message action delivery failure");
    unaccounted -= count;
    details[key] = count;
  }
  if (completed && unaccounted !== 0) throw Error("Incomplete message action results");
  return { trigger: observed, seconds_ago, eligible, queued, failures: details, completed };
}

function parseAudience(value: unknown) {
  if (value === null) return null;
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid message action audience");
  const { eligible, muted } = value as Record<string, unknown>;
  if (!safeCount(eligible) || !safeCount(muted)) throw Error("Invalid message action audience");
  return { eligible, muted };
}

export function parseMessageActionStatus(value: unknown) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid message action status");
  const { command, paused, source, next_run_seconds, cooldown_seconds, executions, queued_deliveries, last_run, audience } =
    value as Record<string, unknown>;
  const sourceState = sourceStates.find(item => item === source);
  if (!messageCommand(command) || command !== command.toLowerCase() || typeof paused !== "boolean" || !sourceState ||
      (next_run_seconds !== null && (!safeCount(next_run_seconds) || paused || next_run_seconds > 2 * MESSAGE_INTERVAL_MAX)) ||
      (cooldown_seconds !== null && (!safeCount(cooldown_seconds) || cooldown_seconds > MESSAGE_INTERVAL_MIN)) ||
      !isUint64Decimal(executions) || !isUint64Decimal(queued_deliveries)) throw Error("Invalid message action status");
  const last = parseLastRun(last_run);
  const recipients = parseAudience(audience);
  if ((last === null) !== (executions === "0") || (cooldown_seconds === null) !== (recipients === null)) {
    throw Error("Invalid message action status");
  }
  return { command, paused, source: sourceState, next_run_seconds, cooldown_seconds, executions, queued_deliveries,
    last_run: last, audience: recipients };
}

export function parseMessageActionPreview(value: unknown) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid message action preview");
  const { command, message, file_variant } = value as Record<string, unknown>;
  if (!messageCommand(command) || command !== command.toLowerCase() ||
      (message !== null && (!message || !messageActionText(message, MESSAGE_RENDER_LIMIT, true))) ||
      (file_variant !== undefined && (message === null || !messageCountryCode(file_variant)))) {
    throw Error("Invalid message action preview");
  }
  return { command, message, ...(file_variant === undefined ? {} : { file_variant }) };
}
