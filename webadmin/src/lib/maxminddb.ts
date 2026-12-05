export const MAXMINDDB_EDITIONS = ["GeoLite2-ASN", "GeoLite2-City", "GeoLite2-Country"] as const;
export const MAXMINDDB_UPLOAD_BYTES = 128 * 1024 * 1024;
export const MAXMINDDB_LENGTH_BYTES = MAXMINDDB_EDITIONS.length * Uint32Array.BYTES_PER_ELEMENT;
export const MAXMINDDB_UPLOAD_TIMEOUT = 180_000;

export type MaxMindStatus = {
  databases: { edition: typeof MAXMINDDB_EDITIONS[number]; build_epoch: number; size: number }[];
};

export function parseMaxMindStatus(value: unknown): MaxMindStatus {
  if (!value || typeof value !== "object" || !("databases" in value) || !Array.isArray(value.databases))
    throw Error("invalid_maxminddb_status");
  const databases: unknown[] = value.databases;
  if (databases.length === 0) return { databases: [] };
  if (databases.length !== MAXMINDDB_EDITIONS.length) throw Error("invalid_maxminddb_status");
  return { databases: MAXMINDDB_EDITIONS.map((edition, index) => {
    const database = databases[index];
    if (!database || typeof database !== "object" || !("edition" in database) || database.edition !== edition ||
        !("build_epoch" in database) || typeof database.build_epoch !== "number" ||
        !Number.isSafeInteger(database.build_epoch) || database.build_epoch <= 0 || database.build_epoch > 253402300799 ||
        !("size" in database) || typeof database.size !== "number" ||
        !Number.isSafeInteger(database.size) || database.size <= 0 || database.size > MAXMINDDB_UPLOAD_BYTES)
      throw Error("invalid_maxminddb_status");
    return { edition, build_epoch: database.build_epoch, size: database.size };
  }) };
}
