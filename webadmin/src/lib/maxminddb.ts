export const MAXMINDDB_EDITIONS = ["GeoLite2-ASN", "GeoLite2-City", "GeoLite2-Country"] as const;
export const MAXMINDDB_UPLOAD_BYTES = 128 * 1024 * 1024;
export const MAXMINDDB_LENGTH_BYTES = MAXMINDDB_EDITIONS.length * Uint32Array.BYTES_PER_ELEMENT;
export const MAXMINDDB_UPLOAD_TIMEOUT = 180_000;

export const MAXMINDDB_UPDATE_RESULTS = [
  "updated", "up_to_date", "credentials_refused", "download_limited",
  "download_failed", "invalid_database", "storage_unavailable",
] as const;
const automaticStates = ["disabled", "enabled", "queued", "running", "unavailable"] as const;
export type MaxMindUpdateResult = typeof MAXMINDDB_UPDATE_RESULTS[number];
export type MaxMindCommand = { action: "save"; account_id: string; license_key: string } |
  { action: "check" | "disable" };

export type MaxMindStatus = {
  databases: { edition: typeof MAXMINDDB_EDITIONS[number]; build_epoch: number; size: number }[];
  automatic?: {
    state: typeof automaticStates[number];
    last_checked_at: number | null;
    next_check_at: number | null;
    result: MaxMindUpdateResult | null;
  };
};

export function readMaxMindCommand(value: Record<string, unknown> | null): MaxMindCommand | null {
  if (!value) return null;
  const { action, account_id, license_key } = value;
  if ((action === "disable" || action === "check") && Object.keys(value).length === 1) return { action };
  if (action === "save" && Object.keys(value).length === 3 &&
      typeof account_id === "string" && /^[1-9][0-9]{0,18}$/.test(account_id) &&
      typeof license_key === "string" && /^[A-Za-z0-9_]{1,128}$/.test(license_key))
    return { action, account_id, license_key };
  return null;
}

const isDate = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value > 0 && value <= 253402300799;

export function parseMaxMindStatus(value: unknown): MaxMindStatus {
  if (!value || typeof value !== "object" || !("databases" in value) || !Array.isArray(value.databases))
    throw Error("invalid_maxminddb_status");
  const databases: unknown[] = value.databases;
  if (databases.length !== 0 && databases.length !== MAXMINDDB_EDITIONS.length) throw Error("invalid_maxminddb_status");
  const status: MaxMindStatus = { databases: databases.map((database, index) => {
    const edition = MAXMINDDB_EDITIONS[index]!;
    if (!database || typeof database !== "object" || !("edition" in database) || database.edition !== edition ||
        !("build_epoch" in database) || !isDate(database.build_epoch) ||
        !("size" in database) || typeof database.size !== "number" ||
        !Number.isSafeInteger(database.size) || database.size <= 0 || database.size > MAXMINDDB_UPLOAD_BYTES)
      throw Error("invalid_maxminddb_status");
    return { edition, build_epoch: database.build_epoch, size: database.size };
  }) };
  if ("automatic" in value) {
    if (!value.automatic || typeof value.automatic !== "object") throw Error("invalid_maxminddb_status");
    const { state, last_checked_at, next_check_at, result } = value.automatic as Record<string, unknown>;
    const validState = automaticStates.find(candidate => candidate === state);
    const validResult = MAXMINDDB_UPDATE_RESULTS.find(candidate => candidate === result);
    if (!validState || (result !== null && !validResult) ||
        (last_checked_at !== null && !isDate(last_checked_at)) || (next_check_at !== null && !isDate(next_check_at)))
      throw Error("invalid_maxminddb_status");
    status.automatic = { state: validState, last_checked_at, next_check_at, result: validResult ?? null };
  }
  return status;
}
