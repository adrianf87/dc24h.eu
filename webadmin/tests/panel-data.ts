import { TRANSFER_COUNTERS } from "../src/lib/transfer-status";

export const transferSnapshot = { statistics: Object.fromEntries(TRANSFER_COUNTERS.map((key, i) => [key, i + 1])) };
export const data = {
  api_version: "v1",
  server: {
    product_id: "dc24h",
    name: "dc24h.eu",
    version: "0.9.20-rc.2+build.96",
    core_running: true,
    uptime_seconds: 3661,
  },
  network: {
    active_connections: 7,
    accepted_connections: 48,
    adc_frames: 144,
    adcs_handshakes: 3,
    security_rejected: 2,
    security_closed: 1,
    rejected_connections: 5,
    closed_connections: 41,
    received_bytes: 4096,
    sent_bytes: 8192,
    peak_connections: 9,
  },
  users: { online: 4, peak_online: 6, successful_logins: 23 },
  chat: { received: 12, public_dispatches: 5, private_dispatches: 3, rejected: 2, flood_limited: 1, errors: 1, queued: 21, unavailable: 0, refused: 0 },
  database: { enabled: false },
};
