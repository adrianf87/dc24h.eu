import { randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { performance } from "node:perf_hooks";
import { parseAccess } from "../src/lib/access.ts";
import { parseManagement } from "../src/lib/management.ts";
import { remoteSessionLifetimeHeader } from "../src/lib/remote-status.ts";
import { decodeJson } from "./private-api-json.ts";
import { aggregateObservability } from "./remote-observability.ts";
import type { RemoteEvent } from "./remote-audit.ts";
import { type Budget, type Challenge, type Credentials, type LoginCeremony, type PasskeyPending, type RemoteOptions, type RemoteTransport, type Session } from "./remote-gateway-types.ts";
import { absoluteTime, cookie, maxBody, remainingLifetime, setCookie, upstream, upstreamUnavailable } from "./remote-gateway-http.ts";

export function createRemoteGatewayState(config: Credentials | RemoteTransport | null, options: RemoteOptions) {
  if (!/^https:\/\/[A-Za-z0-9.-]+(?::[1-9]\d{1,4})?$/.test(options.origin)) throw new Error("HTTPS origin required");
  const clock = options.now ?? Date.now;
  const audit = options.audit ?? (() => {});
  const callUpstream: RemoteTransport = typeof config === "function" ? config : (path, method, body, session) =>
    config ? (options.upstream ?? upstream)(config, path, method, body, session) :
      Promise.reject(Object.assign(new Error("unavailable"), { status: 503 }));
  const sessions = new Map<string, Session>();
  const challenges = new Map<string, Challenge>();
  const passkeyLogins = new Map<string, PasskeyPending>();
  const enrollments = new Map<string, { challenge: string; expires: number; session: Session }>();
  const budgets = new Map<string, Budget>();
  const requestIds = new WeakMap<ServerResponse, string>();
  const observability = aggregateObservability(() => performance.now(), options.incidentJournal);

  const clearAuthority = () => {
    sessions.clear();
    challenges.clear();
    passkeyLogins.clear();
    enrollments.clear();
  };
  const auditLost = () => {
    observability.auditLost();
    if (options.strictAudit) clearAuthority();
  };
  const auditReady = (): boolean => {
    if (!options.strictAudit) return true;
    try { if (options.auditHealthy?.() === true) return true; }
    catch { /* Treat an unreadable audit sink as unavailable. */ }
    auditLost();
    return false;
  };
  const log = (event: RemoteEvent): boolean => {
    // Audit integrations are external observers; a failed sink must not crash
    // the HTTP handler or change the decision to reject a request.
    try {
      const written: unknown = audit(event);
      if (written && typeof written === "object" && "then" in written &&
          typeof written.then === "function") {
        void Promise.resolve(written).catch(() => {});
        if (options.strictAudit) auditLost();
        return !options.strictAudit;
      }
      if (event === "login_refused" || event === "mfa_refused" ||
          event === "passkey_login_refused" || event === "rate_limited")
        observability.observeAudit(event);
      return true;
    } catch { auditLost(); return false; }
  };
  let limiterFailed = false;
  const rateLimiterLost = () => {
    if (limiterFailed) return;
    limiterFailed = true;
    clearAuthority();
    log("rate_limiter_unavailable");
  };
  const rateLimiterReady = () => {
    if (limiterFailed) return false;
    try { if (!options.rateLimits || options.rateLimits.healthy() === true) return true; }
    catch { /* Treat unreadable state as permanent loss for this process. */ }
    rateLimiterLost();
    return false;
  };
  const expired = (session: Session, at: number): boolean =>
    // A wall-clock rollback must revoke the old authority immediately.
    at < session.created || at < session.used ||
    remainingLifetime(session, at) <= 0;
  const validChallenge = (value: LoginCeremony, at: number): boolean =>
    value.issued <= at && at < value.expires;
  const prune = (now: number) => {
    for (const [id, value] of sessions) {
      if (expired(value, now)) sessions.delete(id);
    }
    for (const [id, value] of challenges) if (!validChallenge(value, now)) challenges.delete(id);
    for (const [id, value] of passkeyLogins) if (!validChallenge(value, now)) passkeyLogins.delete(id);
    for (const [id, value] of enrollments) if (value.expires <= now) enrollments.delete(id);
    for (const [id, value] of budgets) if (value.starts + 60_000 <= now) budgets.delete(id);
  };
  const limited = (key: string, limit: number, now: number) => {
    if (options.rateLimits) {
      if (limiterFailed) return true;
      try { return options.rateLimits.hit(key, limit, now); }
      catch {
        rateLimiterLost();
        return true;
      }
    }
    const entry = budgets.get(key);
    if (!entry || entry.starts + 60_000 <= now) { budgets.set(key, { count: 1, starts: now }); return false; }
    entry.count++;
    return entry.count > limit;
  };
  const reply = (res: ServerResponse, status: number, data: unknown, cookies: string[] = [], remainingMs?: number) => {
    if (res.writableEnded || res.destroyed) return;
    // Fixed audit enum only. Never record the triggering actor, cookie or IP.
    if (status === 429) log("rate_limited");
    // Server-generated identifiers correlate the private Apache HTTP reply
    // with gateway outcome evidence. Untrusted client-supplied IDs are ignored.
    const requestId = requestIds.get(res);
    if (requestId && options.diagnostic) {
      const outcome = status >= 500 ? "unavailable" : status >= 400 ? "refused" : "ok";
      try { options.diagnostic(requestId, outcome); }
      catch { /* Diagnostics are never an authentication authority. */ }
    }
    res.writeHead(status, {
      "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store",
      "Pragma": "no-cache", "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
      "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
      ...(requestId ? { "X-DC24H-Request-ID": requestId } : {}),
      ...(status === 429 ? { "Retry-After": "60" } : {}),
      ...(cookies.length ? { "Set-Cookie": cookies } : {}),
      ...(remainingMs === undefined ? {} : { [remoteSessionLifetimeHeader]: String(remainingMs) }),
    });
    res.end(JSON.stringify(data));
  };
  const replySession = (res: ServerResponse, session: Session, at: number, cookies?: string[]) => {
    const remaining = remainingLifetime(session, at);
    reply(res, 200, { schema: 1, authenticated: true, mfa: true, mode: "read-only",
      csrf: session.csrf, expires_in: Math.ceil(remaining / 1000) }, cookies, remaining);
  };
  const rotateSession = (oldKey: string, session: Session, revokePeers = false) => {
    const now = clock();
    if (sessions.get(oldKey) !== session || session.pendingLogouts > 0 || expired(session, now))
      throw Error("Session was revoked during credential mutation");
    const nextKey = randomBytes(32).toString("hex");
    const nextCsrf = randomBytes(32).toString("hex");
    if (revokePeers) {
      // Enrollment changes the actor's authentication factors. Do not leave
      // older browser sessions alive with their pre-enrollment authority.
      for (const [id, other] of sessions) if (other.actor === session.actor) sessions.delete(id);
    } else sessions.delete(oldKey);
    session.csrf = nextCsrf;
    session.used = now;
    sessions.set(nextKey, session);
    const remaining = Math.ceil((session.created + absoluteTime - now) / 1000);
    return { csrf: nextCsrf, cookie: setCookie("dc24h_remote", nextKey, remaining) };
  };
  const active = (req: IncomingMessage, now: number): [string, Session] | null => {
    const id = cookie(req, "dc24h_remote");
    if (!/^[0-9a-f]{64}$/.test(id)) return null;
    const session = sessions.get(id);
    if (!session || session.mfaVerified !== true || expired(session, now)) {
      sessions.delete(id);
      return null;
    }
    try {
      if (options.passkeys && session.passkeyEpoch !== options.passkeys.store.epoch(session.actor)) {
        sessions.delete(id); return null;
      }
    } catch { sessions.delete(id); return null; }
    return [id, session];
  };
  const canCompleteLogin = (req: IncomingMessage, ceremony: LoginCeremony): boolean => {
    const now = clock();
    if (!validChallenge(ceremony, now)) return false;
    const entry = active(req, now);
    return (entry?.[0] ?? null) === ceremony.previousKey && (entry?.[1].pendingLogouts ?? 0) === 0;
  };
  const authorized = async (id: string, value: Session, existing = false): Promise<"ok" | "revoked" | "unavailable"> => {
    if (!config) return "unavailable";
    try {
      if (options.passkeys && value.passkeyEpoch !== options.passkeys.store.epoch(value.actor)) {
        if (existing) sessions.delete(id);
        return "revoked";
      }
      const { grant, apiSession, apiCsrf } = value;
      const catalog = parseManagement(await callUpstream("/api/v1/management", "GET", "", { grant, apiSession, apiCsrf }));
      if (!auditReady() || !rateLimiterReady()) return "unavailable";
      if (catalog.areas[0].allowed && catalog.areas[1].allowed) {
        // A concurrent request may have revoked this session while the API
        // request was in flight. Never restore authority from a late success.
        if (existing && sessions.get(id) !== value) return "revoked";
        if (options.passkeys && value.passkeyEpoch !== options.passkeys.store.epoch(value.actor)) return "revoked";
        return "ok";
      }
      sessions.delete(id);
      log("session_revoked");
      return "revoked";
    } catch (error) {
      const status = (error as { status?: number }).status;
      if (status === 401 || status === 403 || status === 404) {
        sessions.delete(id);
        log("session_revoked");
        return "revoked";
      }
      log("api_unavailable");
      return "unavailable";
    }
  };
  const freshDeviceSession = (id: string, session: Session, at: number): boolean =>
    sessions.get(id) === session && session.pendingLogouts === 0 &&
    !expired(session, at) && at - session.created <= 60_000;

  const readBody = async (req: IncomingMessage, limit = maxBody): Promise<unknown> => {
    const length = req.headers["content-length"];
    if (req.headers["transfer-encoding"] || !/^[1-9]\d{0,4}$/.test(String(length)) ||
        Number(length) > limit || req.headers["content-type"] !== "application/json") throw new Error("bad_body");
    const chunks: Buffer[] = [];
    let size = 0;
    try {
      for await (const part of req) {
        const chunk = part as Buffer;
        chunks.push(chunk);
        size += chunk.length;
        if (size > limit) throw new Error("bad_body");
      }
      if (size !== Number(length)) throw new Error("bad_body");
      const assembled = Buffer.concat(chunks);
      try { return decodeJson(assembled); }
      finally { assembled.fill(0); }
    } finally { for (const chunk of chunks) chunk.fill(0); }
  };
  const provePassword = async (actor: string, proof: string): Promise<Session> => {
    if (!config) throw Object.assign(new Error("unavailable"), { status: 503 });
    const form = "actor_id=" + encodeURIComponent(actor) + "&proof=" + encodeURIComponent(proof);
    const data = await callUpstream("/api/v1/admin/access", "POST", form).catch((error: unknown) => {
      const status = (error as { status?: number } | null)?.status;
      if (typeof status === "number" && status >= 500) log("api_unavailable");
      throw error;
    });
    let issued: ReturnType<typeof parseAccess>;
    try { issued = parseAccess(data); }
    catch {
      log("api_unavailable");
      throw upstreamUnavailable();
    }
    if (issued.actor.id !== actor || !["administrator", "owner"].includes(issued.actor.role))
      throw Error("identity_refused");
    const session: Session = {
      mfaVerified: true, actor, grant: issued.grant, apiSession: issued.session, apiCsrf: issued.csrf,
      csrf: randomBytes(32).toString("hex"), created: 0, used: 0, pendingLogouts: 0,
      passkeyEpoch: options.passkeys?.store.epoch(actor) ?? 0,
    };
    const check = await authorized("pending", session);
    if (check !== "ok") throw Object.assign(new Error("authorization_refused"),
      check === "unavailable" ? { status: 503 } : {});
    return session;
  };
  return {
    active, auditReady, authorized, callUpstream, canCompleteLogin, challenges, clock, config,
    enrollments, expired, freshDeviceSession, limited, log, observability, options, passkeyLogins,
    provePassword, prune, rateLimiterReady, readBody, reply, replySession, requestIds, rotateSession,
    sessions,
  };
}

export type RemoteGatewayState = ReturnType<typeof createRemoteGatewayState>;
