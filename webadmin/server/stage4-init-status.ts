// Exit 3 from dc24h-owner means the Owner write may have committed.
// The installer must not retry that command and must keep the inspect message.
export function nativeInitFailure(binary: string, status: number | null): Error {
  if (binary === "dc24h-owner" && status === 3)
    return Error("Owner bootstrap outcome unknown; inspect storage before retrying");
  return Error("Native initialization command failed: " + binary);
}

export function stage4InitSafeMessage(message: string): boolean {
  return /^(?:Invalid bootstrap (?:field [A-Z0-9_]+|input length)|Invalid or repeated bootstrap field|Invalid database (?:name|operation .*)|Invalid inventory .*|Inventory requires .*|Invalid installation_id|Invalid release metadata|Invalid git_commit|Invalid installed files list|Invalid file .*|Invalid (?:or duplicate )?installed_path|Invalid source_path|Invalid sha256 .*|Bootstrap requires (?:root|a private config under \/etc\/dc24h)|Unsafe bootstrap .*|Bootstrap file changed during reading|Stage IV Apache site (?:is missing|does not match the selected Origin)|Unsafe Stage IV Apache site|Use distinct Stage IV credentials|Usage:.*|Stop Stage IV services before provisioning|Existing Owner requires an audited operator migration|ADMIN_INITIAL_PASSWORD is required for a fresh database|HUB_OWNER_PASSWORD is required for a fresh database|Hub ADC key is missing|Installer database belongs to another installation|Owner bootstrap outcome unknown; inspect storage before retrying|[A-Za-z -]+ failed(?: \(MariaDB [0-9]+\))?)$/.test(message);
}
