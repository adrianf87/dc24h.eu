import type { IncomingMessage, ServerResponse } from "node:http";
import { performance } from "node:perf_hooks";
import { parseRemoteSummary } from "../src/lib/status.ts";
import { type RemoteGatewayState } from "./remote-gateway-state.ts";
import { remainingLifetime, sameSecret } from "./remote-gateway-http.ts";

export async function handleRemoteSession(state: RemoteGatewayState, req: IncomingMessage, res: ServerResponse,
  name: string, now: number) {
  const {
    active, authorized, callUpstream, clock, config, expired, log, observability, readBody, reply,
    replySession, sessions,
  } = state;
  const entry = active(req, now);
  if (!entry) { reply(res, 401, { error: "unauthorized" }); return; }
  const [key, session] = entry;
  if (name === "logout") {
    if (typeof req.headers["x-dc24h-remote-csrf"] !== "string" ||
        !sameSecret(session.csrf, req.headers["x-dc24h-remote-csrf"])) {
      reply(res, 403, { error: "csrf_required" }); return;
    }
    // A concurrent re-login must not survive a logout whose valid CSRF
    // was checked before its request body finished arriving. Track every
    // pending logout so an invalid parallel body cannot clear the guard.
    session.pendingLogouts++;
    try { await readBody(req); }
    catch { reply(res, 400, { error: "bad_request" }); return; }
    finally { session.pendingLogouts--; }
    if (sessions.get(key) !== session) {
      reply(res, 401, { error: "unauthorized" });
      return;
    }
    sessions.delete(key);
    log("logout");
    reply(res, 200, { schema: 1, authenticated: false });
    return;
  }
  const check = await authorized(key, session, true);
  if (check === "revoked") { reply(res, 403, { error: "forbidden" }); return; }
  if (check !== "ok") { reply(res, 503, { error: "unavailable" }); return; }
  // An upstream read may complete after the original request's session
  // deadline. Recheck the clock after awaiting authorization.
  const checkedAt = clock();
  if (sessions.get(key) !== session) {
    reply(res, 403, { error: "forbidden" });
    return;
  }
  if (expired(session, checkedAt)) {
    sessions.delete(key);
    reply(res, 401, { error: "unauthorized" });
    return;
  }
  session.used = checkedAt;
  if (name === "session") {
    replySession(res, session, checkedAt);
    return;
  }
  try {
    if (!config) throw new Error("unavailable");
    const data = parseRemoteSummary(await callUpstream("/api/v1/status", "GET"));
    // The C++ sample may wait behind the final grant check. Account for
    // that wait with a monotonic clock before handing its age to browsers;
    // otherwise a delayed response can masquerade as a fresh observation.
    const sourceReceipt = performance.now();
    if (sessions.get(key) !== session) {
      reply(res, 403, { error: "forbidden" });
      return;
    }
    if (expired(session, clock())) {
      sessions.delete(key);
      reply(res, 401, { error: "unauthorized" });
      return;
    }
    // Permission can be revoked while the status request is in flight.
    // A check performed only before reading status permits a stale request
    // to expose metrics even after the upstream has withdrawn access.
    const finalCheck = await authorized(key, session, true);
    if (finalCheck === "revoked") {
      reply(res, 403, { error: "forbidden" });
      return;
    }
    if (finalCheck !== "ok") {
      reply(res, 503, { error: "unavailable" });
      return;
    }
    if (sessions.get(key) !== session) {
      reply(res, 403, { error: "forbidden" });
      return;
    }
    const replyAt = clock();
    if (expired(session, replyAt)) {
      sessions.delete(key);
      reply(res, 401, { error: "unauthorized" });
      return;
    }
    if (data.observation) {
      const elapsed = performance.now() - sourceReceipt;
      const age = data.observation.source_age_ms + Math.ceil(elapsed);
      if (!Number.isFinite(elapsed) || elapsed < 0 ||
          !Number.isSafeInteger(age) || age > 10_000)
        throw new Error("source_observation_expired");
      data.observation = { schema: 1, source_age_ms: age };
    }
    // The dedicated parser has already validated and constructed only the
    // reviewed aggregate fields; never serialize a raw private API object.
    // An older v1 hub downgrade is not evidence that the last verified
    // sample remains current. Explicitly invalidate the prior timeline.
    observability.observe(data);
    // This counter is a gateway-only signal for thresholded incidents. Do
    // not expose the raw per-process transport refusal total to browsers.
    const publicNetwork = { active_connections: data.network.active_connections,
      accepted_connections: data.network.accepted_connections };
    reply(res, 200, { schema: 1, mode: "read-only", ...data,
      network: publicNetwork,
      ...(data.observation ? { incidents: observability.read() } : {}) },
      [], remainingLifetime(session, replyAt));
  } catch {
    observability.sourceUnavailable();
    log("api_unavailable"); reply(res, 503, { error: "unavailable" });
  }
}
