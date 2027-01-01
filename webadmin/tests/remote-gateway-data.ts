import { WEBADMIN_VERSION } from "../src/lib/status.ts";

export const sessionCsrf = "d".repeat(64);
export const snapshot = {
  schema: 1, mode: "read-only",
  server: { version: WEBADMIN_VERSION, running: true, uptime_seconds: 123 },
  network: { active_connections: 5, accepted_connections: 22 },
  users: { online: 4, peak_online: 7 },
  chat: { received: 10, rejected: 1 },
};
