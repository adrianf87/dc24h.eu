import type { HubSnapshot } from "./status";

export function downloadSnapshot(snapshot: HubSnapshot, observedAt: number, historical: boolean) {
  const { instance_id: _instanceId, ...server } = snapshot.server;
  downloadJson({
    observed_at: new Date(observedAt).toISOString(),
    ...(historical ? { historical: true } : {}),
    ...snapshot,
    server,
  }, "dc24h-snapshot.json");
}

export function downloadJson(value: object, filename: string) {
  const json = JSON.stringify(value, null, 2);
  const url = URL.createObjectURL(new Blob([json], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
