import { isDefiniteWriteFailure, validToken } from "./stage4-store.ts";
import type { IncomingMessage, ServerResponse } from "node:http";
import { PublicUpstreamError } from "./public-backend.ts";
import { createPublicDatabaseState, type DatabaseGateway, registrationRoutes } from "./public-database-state.ts";
import { accountEntryRoutes, createAccountEntryRoutes } from "./public-account-entry.ts";
import { createHostMaintenanceRoutes, hostMaintenanceRoutes } from "./public-host-maintenance.ts";
import { prefix, sessionCookie } from "./public-gateway-http.ts";
import { handleAuthenticatedRoutes } from "./public-authenticated-routes.ts";

export function databasePublicGateway(configuration: DatabaseGateway) {
  const state = createPublicDatabaseState(configuration);
  const {
    client, db, readSiteCookie, reply, sessionExpired,
  } = state;
  const accountEntry = createAccountEntryRoutes(state);
  const hostMaintenance = createHostMaintenanceRoutes(state);

  return async (req: IncomingMessage, res: ServerResponse) => {
    const endpoint = req.url?.startsWith(prefix) ? req.url.slice(prefix.length) : "";
    const method = req.method === "POST" && (endpoint === "tls/renewal" || endpoint === "maxminddb") ?
      "POST" : registrationRoutes.get(endpoint);
    if (!method || req.method !== method) return reply(res, 404, { error: "not_found" });
    const ip = client(req, method);
    if (!ip) return reply(res, 403, { error: "forbidden" });
    if (method === "GET" && (req.headers["transfer-encoding"] ||
        (req.headers["content-length"] && req.headers["content-length"] !== "0")))
      return reply(res, 400, { error: "bad_request" });
    const supplied = req.headers["x-dc24h-stage4-csrf"];
    try {
      if (accountEntryRoutes.has(endpoint)) return await accountEntry(req, res, endpoint, ip, supplied);
      const token = readSiteCookie(req, sessionCookie);
      const active = validToken(token) && await db.session(token);
      if (!active) return sessionExpired(res);
      if (hostMaintenanceRoutes.has(endpoint)) {
        return await hostMaintenance(req, res, endpoint, method, token, active, supplied, ip);
      }
      return await handleAuthenticatedRoutes(state, req, res, endpoint, method, token, active, supplied, ip);
    } catch (error) {
      const writes = endpoint === "login/send" || endpoint === "register/send" ||
        endpoint === "login/verify" || endpoint === "register/verify" ||
        endpoint === "password/change" || endpoint === "password/reset/confirm" ||
        endpoint === "logout" || endpoint === "sessions/revoke";
      if (!writes || isDefiniteWriteFailure(error) ||
          (error instanceof PublicUpstreamError && error.code === "unavailable"))
        return reply(res, 503, { error: "unavailable" });
      return reply(res, 503, { error: "outcome_unknown" });
    }
  };
}
