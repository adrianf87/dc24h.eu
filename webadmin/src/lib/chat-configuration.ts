export interface ChatConfiguration {
  max_text_bytes: number;
  public_enabled: boolean;
  private_enabled: boolean;
  actions_enabled: boolean;
  welcome_enabled: boolean;
  motd_enabled: boolean;
  guest_slow_mode?: {
    mode: "off" | "observe" | "enforce";
    interval_seconds: number;
  };
  anti_flood: {
    max_messages_per_second: number;
    message_burst: number;
    max_bytes_per_second: number;
    byte_burst: number;
  } | null;
}

const MAX_TEXT_BYTES = 16_384;
const MAX_MESSAGE_BUDGET = 1_000_000;
const MAX_BYTE_BUDGET = 16_777_216;
const MAX_SLOW_MODE_SECONDS = 300;

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid chat configuration");
  return value as Record<string, unknown>;
}

function readSwitch(value: unknown): boolean {
  if (typeof value !== "boolean") throw new Error("Invalid chat configuration switch");
  return value;
}

function readLimit(value: unknown, maximum: number, minimum = 1): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new Error("Invalid chat configuration limit");
  }
  return value;
}

function readGuestSlowMode(value: unknown): NonNullable<ChatConfiguration["guest_slow_mode"]> {
  const { mode, interval_seconds } = record(value);
  if (mode !== "off" && mode !== "observe" && mode !== "enforce") throw new Error("Invalid guest slow mode");
  return { mode, interval_seconds: readLimit(interval_seconds, MAX_SLOW_MODE_SECONDS) };
}

export function parseChatConfiguration(value: unknown): ChatConfiguration {
  const configuration = record(value);
  const flood = configuration.anti_flood === null ? null : record(configuration.anti_flood);
  return {
    max_text_bytes: readLimit(configuration.max_text_bytes, MAX_TEXT_BYTES),
    public_enabled: readSwitch(configuration.public_enabled),
    private_enabled: readSwitch(configuration.private_enabled),
    actions_enabled: readSwitch(configuration.actions_enabled),
    welcome_enabled: readSwitch(configuration.welcome_enabled),
    motd_enabled: readSwitch(configuration.motd_enabled),
    ...(configuration.guest_slow_mode === undefined ? {} : { guest_slow_mode: readGuestSlowMode(configuration.guest_slow_mode) }),
    anti_flood: flood && {
      max_messages_per_second: readLimit(flood.max_messages_per_second, MAX_MESSAGE_BUDGET),
      message_burst: readLimit(flood.message_burst, MAX_MESSAGE_BUDGET),
      max_bytes_per_second: readLimit(flood.max_bytes_per_second, MAX_BYTE_BUDGET),
      byte_burst: readLimit(flood.byte_burst, MAX_BYTE_BUDGET, MAX_TEXT_BYTES),
    },
  };
}
