export const HUBLIST_FIELDS = [
  "website", "network", "owner", "software", "version", "users", "total_share", "total_files",
  "minimum_share", "maximum_share", "minimum_slots", "maximum_slots", "minimum_hubs", "maximum_hubs",
  "maximum_users", "uptime",
] as const;
export type HublistField = typeof HUBLIST_FIELDS[number];
export const HUBLIST_INTERVAL_MAX = 31_536_000;
const DEFAULT_HUBLIST_ENTRY_COUNT = 5;
export const MAX_HUBLIST_ENTRY_COUNT = 50;

const outcomes = ["accepted", "sent", "rejected", "unavailable", "protocol_error"] as const;
type Outcome = typeof outcomes[number];
export type HublistEntry = { address: string; port: number | null; target: string | null };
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
  max_entries?: number;
  entries?: (HublistEntry | null)[];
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
export const isHublistEntryNumber = (value: string) =>
  /^[1-9]\d?$/.test(value) && Number(value) <= MAX_HUBLIST_ENTRY_COUNT;
export const isHublistPort = (value: string) => /^\d{1,5}$/.test(value) && Number(value) >= 1 && Number(value) <= 65535;
export function isHublistEntryAddress(value: string): boolean {
  const base = value.includes("://") ? value : "adc://" + value;
  if (!isTarget(base)) return false;
  const authority = base.slice(base.indexOf("://") + 3).split("/", 1)[0];
  return authority.startsWith("[") ? authority.endsWith("]") : !authority.includes(":");
}
export const isHublistAddress = (value: string) => value === "" || url(value, /^adcs?:\/\//);
export const isHublistWebsite = (value: string) => value === "" || url(value, /^https?:\/\//) && !value.includes("?");
export function isHublistMetadata(value: string, field: "NE" | "OW"): boolean {
  if (value.length > 128 || value.startsWith(" ") || value.endsWith(" ")) return false;
  const parameter = field + value;
  return parameter === parameter.normalize("NFC") && !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value) &&
    new TextEncoder().encode(value).length <= 128;
}

function distinct<T>(values: T[]): boolean { return new Set(values).size === values.length; }
function targetList(values: unknown): values is string[] {
  return Array.isArray(values) && values.length <= MAX_HUBLIST_ENTRY_COUNT && distinct(values) &&
    values.every(value => typeof value === "string" && isTarget(value));
}
function fieldList(values: unknown): values is HublistField[] {
  return Array.isArray(values) && values.length <= HUBLIST_FIELDS.length && distinct(values) &&
    values.every(value => (HUBLIST_FIELDS as readonly unknown[]).includes(value));
}
export const isHublistTargets = (value: string) => value.length <= 1024 && targetList(value === "" ? [] : value.split(" "));
export const isHublistPublished = (value: string) => fieldList(value === "" ? [] : value.split(" "));

const record = (value: unknown) => {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("Invalid hublist response");
  return value as Record<string, unknown>;
};

function parseEntries(value: unknown, targets: string[], limit: number): (HublistEntry | null)[] {
  if (!Array.isArray(value) || value.length !== limit) throw Error("Invalid hublist entries");
  const entries = Array.from(value, (entry): HublistEntry | null => {
    if (entry === null) return null;
    const { address, port, target } = record(entry);
    if (typeof address !== "string" || (address !== "" && !isHublistEntryAddress(address)) ||
        (port !== null && (typeof port !== "number" || !isHublistPort(String(port)))) ||
        (target !== null && (typeof target !== "string" || !isTarget(target))) ||
        (target !== null) !== (address !== "" && port !== null)) throw Error("Invalid hublist entry");
    return { address, port, target };
  });
  const complete = entries.flatMap(entry => entry?.target ? [entry.target] : []);
  if (complete.length !== targets.length || complete.some((target, i) => target !== targets[i]))
    throw Error("Inconsistent hublist registrations");
  return entries;
}

export function parseHublistSettings(value: unknown): HublistSettings {
  const { editable, enabled, ping_enabled, register_on_startup, registration_interval,
    address, website, network, owner, targets, entries, max_entries, published, registration } = record(value);
  const limit = max_entries === undefined ? DEFAULT_HUBLIST_ENTRY_COUNT : max_entries;
  if (typeof limit !== "number" || !isHublistEntryNumber(String(limit))) throw Error("Invalid hublist entry limit");
  if (typeof editable !== "boolean" || typeof enabled !== "boolean" || typeof ping_enabled !== "boolean" ||
      typeof register_on_startup !== "boolean" || typeof registration_interval !== "number" ||
      !Number.isInteger(registration_interval) || registration_interval < 0 || registration_interval > HUBLIST_INTERVAL_MAX ||
      typeof address !== "string" || !isHublistAddress(address) || typeof website !== "string" || !isHublistWebsite(website) ||
      typeof network !== "string" || !isHublistMetadata(network, "NE") || typeof owner !== "string" || !isHublistMetadata(owner, "OW") ||
      !targetList(targets) || targets.length > limit || !fieldList(published)) throw Error("Invalid hublist settings");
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
    address, website, network, owner, targets, published, registration: latest,
    ...(max_entries === undefined ? {} : { max_entries: limit }),
    ...(entries === undefined ? {} : { entries: parseEntries(entries, targets, limit) }) };
}
