export const HUBLIST_FIELDS = [
  "website", "network", "owner", "software", "version", "users", "total_share", "total_files",
  "minimum_share", "maximum_share", "minimum_slots", "maximum_slots", "minimum_hubs", "maximum_hubs",
  "maximum_users", "uptime",
] as const;
export type HublistField = typeof HUBLIST_FIELDS[number];
export const HUBLIST_INTERVAL_MAX = 31_536_000;

const outcomes = ["accepted", "sent", "rejected", "unavailable", "protocol_error"] as const;
type Outcome = typeof outcomes[number];
export type HublistSettings = {
  editable: boolean;
  enabled: boolean;
  ping_enabled: boolean;
  register_on_startup: boolean;
  registration_interval: number;
  address: string;
  website: string;
  network: string;
  owner: string;
  targets: string[];
  published: HublistField[];
  registration: { attempted_at: number; attempts: { target: string; outcome: Outcome }[] } | null;
};

function url(value: string, scheme: RegExp): boolean {
  if (value.length > 256 || !scheme.test(value) || /[^\u0021-\u007e]|\\/.test(value)) return false;
  try {
    const parsed = new URL(value);
    return !!parsed.hostname && !parsed.username && !parsed.password && !parsed.hash && parsed.port !== "0";
  } catch { return false; }
}
const isTarget = (value: string) => url(value, /^(?:adc|adcs|http|https):\/\//) && !value.includes("?");
export const isHublistAddress = (value: string) => value === "" || url(value, /^adcs?:\/\//);
export const isHublistWebsite = (value: string) => value === "" || url(value, /^https?:\/\//) && !value.includes("?");
export const isHublistMetadata = (value: string) => new TextEncoder().encode(value).length <= 128 &&
  !value.startsWith(" ") && !value.endsWith(" ") &&
  value.normalize("NFC") === value && !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value);

function distinct<T>(values: T[]): boolean { return new Set(values).size === values.length; }
function targetList(values: unknown): values is string[] {
  return Array.isArray(values) && values.length <= 4 && distinct(values) &&
    values.every(value => typeof value === "string" && isTarget(value)) && values.join(" ").length <= 1024;
}
function fieldList(values: unknown): values is HublistField[] {
  return Array.isArray(values) && values.length <= HUBLIST_FIELDS.length && distinct(values) &&
    values.every(value => (HUBLIST_FIELDS as readonly unknown[]).includes(value));
}
export const isHublistTargets = (value: string) => targetList(value === "" ? [] : value.split(" "));
export const isHublistPublished = (value: string) => fieldList(value === "" ? [] : value.split(" "));

const record = (value: unknown) => {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid hublist response");
  return value as Record<string, unknown>;
};

export function parseHublistSettings(value: unknown): HublistSettings {
  const { editable, enabled, ping_enabled, register_on_startup, registration_interval,
    address, website, network, owner, targets, published, registration } = record(value);
  if (typeof editable !== "boolean" || typeof enabled !== "boolean" || typeof ping_enabled !== "boolean" ||
      typeof register_on_startup !== "boolean" || typeof registration_interval !== "number" ||
      !Number.isInteger(registration_interval) || registration_interval < 0 || registration_interval > HUBLIST_INTERVAL_MAX ||
      typeof address !== "string" || !isHublistAddress(address) || typeof website !== "string" || !isHublistWebsite(website) ||
      typeof network !== "string" || !isHublistMetadata(network) || typeof owner !== "string" || !isHublistMetadata(owner) ||
      !targetList(targets) || !fieldList(published)) throw Error("Invalid hublist settings");
  let latest: HublistSettings["registration"] = null;
  if (registration !== null) {
    const { attempted_at, attempts } = record(registration);
    if (typeof attempted_at !== "number" || !Number.isSafeInteger(attempted_at) || attempted_at < 0 ||
        !Array.isArray(attempts) || attempts.length > targets.length) throw Error("Invalid hublist status");
    latest = { attempted_at, attempts: attempts.map(attempt => {
      const { target, outcome } = record(attempt);
      if (typeof target !== "string" || !targets.includes(target) ||
          !(outcomes as readonly unknown[]).includes(outcome)) throw Error("Invalid hublist attempt");
      return { target, outcome: outcome as Outcome };
    }) };
  }
  return { editable, enabled, ping_enabled, register_on_startup, registration_interval,
    address, website, network, owner, targets, published, registration: latest };
}
