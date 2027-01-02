import type { HubSnapshot } from "./status";

export function downloadSnapshot(snapshot: HubSnapshot, observedAt: number, historical: boolean) {
  const { instance_id: _instanceId, ...server } = snapshot.server;
  const json = JSON.stringify({
    observed_at: new Date(observedAt).toISOString(),
    ...(historical ? { historical: true } : {}),
    ...snapshot,
    server,
  }, null, 2);
  const url = URL.createObjectURL(new Blob([json], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "dc24h-snapshot.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
