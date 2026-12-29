import { EDITABLE_SETTINGS, validSetting } from "./configuration-editor.ts";
import type { EditableSetting } from "./configuration-editor.ts";

export const maintenanceRevision = (value: string) => /^[0-9a-f]{64}$/.test(value);

export function parseWindowsService(input: unknown) {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw Error("Invalid Windows service");
  const { schema, available, unit, active_state, sub_state, result } = input as Record<string, unknown>;
  const state = (value: unknown): value is string => typeof value === "string" && /^[a-z-]{1,48}$/.test(value);
  if (schema !== 1 || available !== true || unit !== "dc24h" || !state(active_state) ||
      !state(sub_state) || !state(result)) throw Error("Invalid Windows service");
  return { activeState: active_state, subState: sub_state, result };
}

export function parseWindowsConfiguration(input: unknown) {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw Error("Invalid Windows configuration");
  const { schema, restart_required, revision, rollback_available, values } = input as Record<string, unknown>;
  if (schema !== 1 || restart_required !== true || typeof revision !== "string" || !maintenanceRevision(revision) ||
      typeof rollback_available !== "boolean" || !values || typeof values !== "object" || Array.isArray(values))
    throw Error("Invalid Windows configuration");
  const fields: Partial<Record<EditableSetting, string>> = {};
  for (const [key, value] of Object.entries(values)) {
    const field = (EDITABLE_SETTINGS as readonly string[]).includes(key) ? key as EditableSetting : undefined;
    if (!field || typeof value !== "string" || !validSetting(field, value)) throw Error("Invalid Windows configuration");
    fields[field] = value;
  }
  return { revision, rollbackAvailable: rollback_available, fields };
}
