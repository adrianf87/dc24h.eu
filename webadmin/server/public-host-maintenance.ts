import { stage4SessionDigest } from "./stage4-store.ts";
import type { IncomingMessage, ServerResponse } from "node:http";
import { PublicUpstreamError } from "./public-backend.ts";
import { MAXMINDDB_LENGTH_BYTES, MAXMINDDB_UPLOAD_BYTES, readMaxMindCommand } from "../src/lib/maxminddb.ts";
import type { TlsRenewalOperation } from "../src/lib/tls-renewal.ts";
import { type ActivePublicSession, type PublicDatabaseState, type SubmittedCsrf } from "./public-database-state.ts";
import { body, exactFields } from "./public-gateway-http.ts";

export const hostMaintenanceRoutes = new Set([
  "maxminddb", "maxminddb/automatic", "tls/renewal", "tls/renewal/check", "tls/renewal/run",
]);
export function createHostMaintenanceRoutes(state: PublicDatabaseState) {
  const {
    backend, capabilities, db, limited, minutes, renew, reply, sessionExpired,
  } = state;
  let maxmindUpload = false;
  return async (req: IncomingMessage, res: ServerResponse, endpoint: string, method: string,
    token: string, active: ActivePublicSession, supplied: SubmittedCsrf, ip: string) => {
    const rateLimited = () => reply(res, 429, { error: "rate_limited" });
    if (endpoint === "maxminddb" || endpoint === "maxminddb/automatic") {
      const writes = method === "POST";
      const upload = writes && endpoint === "maxminddb";
      const role = active.identity.role;
      if (role !== "owner" && (writes || role !== "administrator"))
        return reply(res, 403, { error: "forbidden" });
      if (writes && !db.isCsrf("session", token, supplied)) return reply(res, 403, { error: "csrf_required" });
      if (capabilities && (capabilities.geoip === "none" || (writes && capabilities.geoip !== "manage")))
        return reply(res, 501, { error: "not_implemented" });
      const command = endpoint === "maxminddb/automatic" ? readMaxMindCommand(await body(req).catch(() => null)) : null;
      if (endpoint === "maxminddb/automatic" && !command)
        return reply(res, 400, { error: "invalid_maxminddb_settings" });
      if (upload) {
        const length = req.headers["content-length"];
        if (req.headers["transfer-encoding"] !== undefined || req.headers["content-encoding"] !== undefined ||
            req.headers["content-type"] !== "application/octet-stream" || typeof length !== "string" ||
            !/^[1-9]\d{0,8}$/.test(length) || Number(length) <= MAXMINDDB_LENGTH_BYTES)
          return reply(res, 400, { error: "invalid_archives" });
        if (Number(length) > MAXMINDDB_UPLOAD_BYTES) return reply(res, 413, { error: "upload_too_large" });
      }
      const limit = upload ? 4 : writes ? 8 : 30;
      if (!await limited(endpoint + ":" + method, ip, limit * 4, limit,
        [[endpoint + ":" + method + ":actor:" + active.identity.id, limit, minutes]])) return rateLimited();
      if (upload && maxmindUpload) return reply(res, 409, { error: "maxminddb_busy" });
      if (upload) maxmindUpload = true;
      try {
        const data = await backend.maxminddb(stage4SessionDigest(token), command ?? (upload ? req : undefined));
        const background = !writes && req.headers["x-dc24h-background-refresh"] === "1";
        return await renew(res, active, { schema: 1, data }, background);
      } catch (error) {
        if (error instanceof PublicUpstreamError) {
          if (error.status === 401) return sessionExpired(res);
          if (error.status === 403) return reply(res, 403, { error: "forbidden" });
          if (error.status === 409)
            return reply(res, 409, { error: error.code === "maxminddb_not_configured" ? error.code : "maxminddb_busy" });
          if (error.status === 413) return reply(res, 413, { error: "upload_too_large" });
          if (error.status === 400 &&
              ["invalid_archives", "invalid_asn_archive", "invalid_city_archive", "invalid_country_archive",
                "invalid_maxminddb_settings"].includes(String(error.code)))
            return reply(res, 400, { error: error.code });
          if (error.code === "maxminddb_unavailable") return reply(res, 503, { error: error.code });
        }
        return reply(res, 503, { error: writes ? "outcome_unknown" : "maxminddb_unavailable" });
      } finally {
        if (upload) maxmindUpload = false;
      }
    }
    if (endpoint === "tls/renewal" || endpoint === "tls/renewal/check" || endpoint === "tls/renewal/run") {
      const toggle = endpoint === "tls/renewal" && method === "POST";
      const scheduledRun = endpoint === "tls/renewal/run";
      const mutation = toggle || scheduledRun;
      if (scheduledRun && !capabilities?.windowsMaintenance) return reply(res, 404, { error: "not_found" });
      if (!["owner", "administrator"].includes(active.identity.role) || (mutation && active.identity.role !== "owner"))
        return reply(res, 403, { error: "forbidden" });
      if (method === "POST" && !db.isCsrf("session", token, supplied))
        return reply(res, 403, { error: "csrf_required" });
      if (capabilities && !capabilities.tlsControl) return reply(res, 501, { error: "not_implemented" });
      let operation: TlsRenewalOperation = "status";
      if (method === "POST") {
        const data = await body(req).catch(() => null);
        const fields = toggle ? ["enabled"] : [];
        if (!data || !exactFields(data, fields)) return reply(res, 400, { error: "bad_request" });
        operation = scheduledRun ? "run" : "check";
        if (toggle) {
          if (typeof data.enabled !== "boolean") return reply(res, 400, { error: "bad_request" });
          operation = data.enabled ? "enable" : "disable";
        }
      }
      const limit = mutation ? 4 : method === "POST" ? 8 : 30;
      if (!await limited(endpoint + ":" + method, ip, limit * 4, limit,
        [["tls:" + method + ":actor:" + active.identity.id, limit, minutes]])) return rateLimited();
      try {
        const result = await backend.tlsRenewal(operation, stage4SessionDigest(token));
        return await renew(res, active, { schema: 1, data: result });
      } catch (error) {
        if (error instanceof PublicUpstreamError) {
          if (error.status === 401) return sessionExpired(res);
          if (error.status === 429) return rateLimited();
          if (error.status === 403) return reply(res, 403, { error: "forbidden" });
          if (error.code === "tls_unavailable") return reply(res, 503, { error: "tls_unavailable" });
        }
        return reply(res, 503, { error: mutation ? "outcome_unknown" : "tls_unavailable" });
      }
    }
    return reply(res, 404, { error: "not_found" });
  };
}
