export type Stage4Capabilities = {
  hubMonitor: boolean;
  hubControl: boolean;
  tlsControl: boolean;
  windowsMaintenance?: boolean;
  geoip: "none" | "read" | "manage";
};

export const defaultStage4Capabilities: Stage4Capabilities = {
  hubMonitor: true, hubControl: true, tlsControl: true, geoip: "manage",
};

export function readStage4Capabilities(value: unknown): Stage4Capabilities {
  if (value === undefined) return defaultStage4Capabilities;
  const fields = value && typeof value === "object" ? value as Record<string, unknown> : {};
  return {
    hubMonitor: fields.hubMonitor === true, hubControl: fields.hubControl === true, tlsControl: fields.tlsControl === true,
    geoip: fields.geoip === "manage" || fields.geoip === "read" ? fields.geoip : "none",
    ...(fields.windowsMaintenance === true ? { windowsMaintenance: true } : {}),
  };
}
