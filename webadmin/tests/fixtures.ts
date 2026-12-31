import { KICK_COUNTERS } from "../src/lib/kick.ts";
import { MUTE_COUNTERS } from "../src/lib/mute.ts";
import { TRANSFER_COUNTERS } from "../src/lib/transfer-status.ts";

export const snapshot = {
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

export const chatConfiguration = {
  max_text_bytes: 4096,
  public_enabled: true,
  private_enabled: false,
  actions_enabled: true,
  welcome_enabled: false,
  motd_enabled: true,
  anti_flood: { max_messages_per_second: 5, message_burst: 10, max_bytes_per_second: 32768, byte_burst: 131072 },
};

export const searchSnapshot = {
  statistics: { queries_received: 1, queries_routed: 2, queries_rejected: 3, queries_rate_limited: 4, queries_ignored: 5, query_errors: 6,
    query_queued: 7, query_unavailable: 8, query_refused: 9, query_canceled: 10,
    results_received: 11, results_routed: 12, results_rejected: 13, results_rate_limited: 14, results_recipient_limited: 15, result_errors: 16,
    result_queued: 17, result_unavailable: 18, result_refused: 19, tracked_searches: 1 },
  configuration: { queries_enabled: true, results_enabled: true, guest_queries: true, guest_results: true, require_result_token: false,
    max_active_searches: 4096, max_active_per_user: 8, search_lifetime_seconds: 60,
    query_rate: 10, query_burst: 32, query_byte_rate: 32768, query_byte_burst: 131072,
    result_rate: 64, result_burst: 128, result_byte_rate: 262144, result_byte_burst: 1048576 },
};

export const transferConfiguration = {
  ctm_enabled: true, rcm_enabled: true, guest_initiate: true, guest_receive: true,
  request_rate: 32, request_burst: 64, request_byte_rate: 131072, request_byte_burst: 262144,
  incoming_rate: 128, incoming_burst: 256, incoming_byte_rate: 524288, incoming_byte_burst: 1048576,
  allowed_protocols: "any" as const,
};

export const dashboardSnapshot = {
  ...snapshot,
  kick: Object.fromEntries(KICK_COUNTERS.map(key => [key, key === "succeeded" ? "18446744073709551615" : "0"])),
  mute: { ...Object.fromEntries(MUTE_COUNTERS.map(key => [key, "0"])), applied: "7", public_blocked: "8", private_blocked: "9" },
  search: searchSnapshot,
  transfers: { statistics: Object.fromEntries(TRANSFER_COUNTERS.map((key, index) => [key, index + 1])) },
  dashboard: {
    schema: 1, core_running: true, database_enabled: false, uptime_seconds: "3661",
    users_online: "4", users_peak: "6", users_logins: "23",
    connections_active: "7", connections_peak: "9", connections_accepted: "48", connections_rejected: "5", connections_closed: "41",
    security_rejected: "2", security_closed: "1", adc_frames: "144", adcs_handshakes: "3", bytes_received: "4096", bytes_sent: "8192",
    chat_received: "12", chat_public: "5", chat_private: "3", chat_rejected: "2", chat_flood_limited: "1",
    search_queries: "1", search_routed: "2", search_rejected: "3", search_results: "11", search_tracked: "1",
    transfers_ctm: "1", transfers_rcm: "11", transfers_peer_unsupported: "21", transfers_peer_failed: "22",
    kicks_succeeded: "18446744073709551615", kicks_refused: "0", mutes_applied: "7", mutes_public_blocked: "8", mutes_private_blocked: "9",
  },
};

export const quotedBanBatch = Array.from({ length: 5 }, (_, index) => ({
  kind: "cid",
  subject: String.fromCharCode(66 + index) + "A".repeat(38),
  reason: '"'.repeat(256),
  expiry: "duration:3600",
}));
