import { stage4SessionDigest } from "./stage4-store.ts";
import type { IncomingMessage, ServerResponse } from "node:http";
import { PublicUpstreamError } from "./public-backend.ts";
import { liveModerationOperation, readAdminInput } from "./public-admin.ts";
import { type ActivePublicSession, hubReads, type PublicDatabaseState, strongPassword, type SubmittedCsrf } from "./public-database-state.ts";
import { body, exactFields, pendingCookie, sessionCookie } from "./public-gateway-http.ts";

export async function handleAuthenticatedRoutes(state: PublicDatabaseState, req: IncomingMessage, res: ServerResponse,
  endpoint: string, method: string, token: string, active: ActivePublicSession, supplied: SubmittedCsrf, ip: string) {
  const {
    backend, capabilities, clear, db, limited, minutes, renew, reply, sessionExpired, sessionOutput,
    sessionRenewed, transport,
  } = state;
  const rateLimited = () => reply(res, 429, { error: "rate_limited" });
  const hubRead = hubReads.get(endpoint);
  if (endpoint === "identity-summary" || endpoint === "admin" || hubRead) {
    const admin = endpoint === "admin";
    const staff = ["owner", "administrator"].includes(active.identity.role);
    const auditReader = admin && ["operator", "moderator", "vip"].includes(active.identity.role);
    if (!staff && !admin) return reply(res, 403, { error: "forbidden" });
    if (admin && !db.isCsrf("session", token, supplied)) return reply(res, 403, { error: "csrf_required" });
    const input = admin ? readAdminInput(await body(req, staff ? 8192 : 4096).catch(() => ({}))) : null;
    if (admin && !input) return reply(res, 400, { error: "bad_request" });
    if (input?.operation === "appeals.public") return reply(res, 403, { error: "forbidden" });
    if (!staff && !input?.operation.startsWith("my.") &&
        !(auditReader && (input?.operation === "audit.list" || input?.operation === "kicks.list" || input?.operation === "kicks.detail")))
      return reply(res, 403, { error: "forbidden" });
    if (input?.operation.startsWith("hublist.") && input.operation !== "hublist.status" && active.identity.role !== "owner")
      return reply(res, 403, { error: "forbidden" });
    if (input && (input.operation.startsWith("service.") || input.operation.startsWith("configuration."))) {
      if (!capabilities?.windowsMaintenance) return reply(res, 400, { error: "bad_request" });
      if (input.operation !== "service.status" && input.operation !== "configuration.read" && active.identity.role !== "owner")
        return reply(res, 403, { error: "forbidden" });
    }
    if (capabilities && ((hubRead && !capabilities.hubMonitor) ||
        (!capabilities.tlsControl && input?.operation.startsWith("certificates.")) ||
        (!capabilities.hubControl && input &&
          (input.operation.startsWith("hub.") || input.operation.startsWith("hublist.") || liveModerationOperation(input.operation)))))
      return reply(res, 501, { error: "not_implemented" });
    if (!await limited(endpoint, ip, admin ? 120 : 300, admin ? 20 : 30,
      [[endpoint + ":actor:" + active.identity.id, admin ? 20 : 30, minutes]])) return rateLimited();
    if (input?.operation === "session.idle.set" && await db.touch(token, active.identity) === null) return sessionExpired(res);
    try {
      let result: unknown;
      if (input) {
        result = input.parse(await backend.adminOperation(input.operation, input.values, stage4SessionDigest(token)));
      } else result = hubRead ? await backend.hubRead(hubRead) : await backend.identitySummary();
      const background = (hubRead === "status" || hubRead === "users") &&
        req.headers["x-dc24h-background-refresh"] === "1";
      return await renew(res, active, { schema: 1, data: result }, background);
    } catch (error) {
      if (error instanceof PublicUpstreamError) {
        if (error.status === 401) return sessionExpired(res);
        if (error.status === 429) return rateLimited();
        if (input?.operation.startsWith("hub.messages.") && error.status === 400 && error.code === "invalid_message_action")
          return reply(res, 400, { error: "invalid_message_action" });
        if (input?.operation === "hub.share.set" && error.status === 400 && error.code === "invalid_share_limits")
          return reply(res, 400, { error: "invalid_share_limits" });
        if (input?.operation === "hublist.limit.set" && error.status === 409 && error.code === "hublist_limit_in_use")
          return reply(res, 409, { error: "hublist_limit_in_use" });
        if (input?.operation === "certificates.set" && [400, 409].includes(error.status) && error.code === "invalid_certificate")
          return reply(res, error.status, { error: "invalid_certificate" });
        if (input?.operation.startsWith("certificates.") && error.code === "certificates_unavailable")
          return reply(res, 503, { error: "certificates_unavailable" });
        if (input && (liveModerationOperation(input.operation) || input.operation.startsWith("kicks.") ||
            input.operation.startsWith("bans.")) &&
            typeof error.code === "string" &&
            ["already_closing", "stale_session", "operation_conflict", "ban_capacity", "approval_required"].includes(error.code))
          return reply(res, error.status, { error: error.code });
        if ([400, 403, 404, 409].includes(error.status)) return reply(res, error.status, { error: "operation_refused" });
        if (hubRead === "ready" && error.status === 503) return reply(res, 503, { error: "not_ready_or_unavailable" });
      }
      return reply(res, 503, { error: input?.writes ? "outcome_unknown" : "unavailable" });
    }
  }
  if (method === "POST" && !db.isCsrf("session", token, supplied))
    return reply(res, 403, { error: "csrf_required" });
  if (endpoint === "summary") {
    if (!["owner", "administrator"].includes(active.identity.role))
      return reply(res, 403, { error: "forbidden" });
    const available = await backend.health();
    return await renew(res, active, { schema: 1, summary: { account_service: available ? "available" : "unavailable" } });
  }
  if (endpoint === "session") {
    const idleSeconds = await db.touch(token, active.identity);
    if (idleSeconds === null) return sessionExpired(res);
    return sessionRenewed(res, token, idleSeconds, { ...sessionOutput(active, idleSeconds), ...transport });
  }
  const data = await body(req).catch(() => null);
  if (endpoint === "password/change") {
    if (!data || !exactFields(data, ["password"]) || !strongPassword(data.password))
      return reply(res, 400, { error: "bad_request" });
    if (!await limited(endpoint, ip, 8, 4, [["change:account:" + active.identity.id, 3, minutes]]))
      return rateLimited();
    try {
      if (!await backend.change(stage4SessionDigest(token), data.password))
        return reply(res, 403, { error: "password_refused" });
    } catch (error) {
      if (error instanceof PublicUpstreamError && error.code === "outcome_unknown")
        return reply(res, 503, { error: "outcome_unknown" });
      if (error instanceof PublicUpstreamError && error.code === "unavailable")
        return reply(res, 503, { error: "unavailable" });
      throw error;
    }
    try {
      await db.revoke(token, active.identity.id, "password_change");
    } catch {
      // The credential update already passed at the C++ authority.
      return reply(res, 503, { error: "outcome_unknown" });
    }
  } else {
    if (!data || !exactFields(data, [])) return reply(res, 400, { error: "bad_request" });
    await db.revoke(token, active.identity.id, endpoint === "logout" ? "logout" : "revoke_sessions");
  }
  return reply(res, 200, { schema: 1, authenticated: false }, [clear(sessionCookie), clear(pendingCookie)]);
}
