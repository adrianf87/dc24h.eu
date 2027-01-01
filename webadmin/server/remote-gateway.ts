// A separate, loopback-only session gateway. Never mount this handler in Vite
// or in the public-facing WebAdmin adapter.
import { randomBytes, timingSafeEqual } from "node:crypto";
import { request } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import { performance } from "node:perf_hooks";
import { parseAccess } from "../src/lib/access.ts";
import { parseManagement } from "../src/lib/management.ts";
import { parseRemoteSummary } from "../src/lib/status.ts";
import { remoteSessionLifetimeHeader } from "../src/lib/remote-status.ts";
import { decodeJson, readPrivateApiJson } from "./private-api-json.ts";
import type { PasskeyCeremonies } from "./remote-webauthn.ts";
import type { PasskeyStore } from "./remote-passkeys.ts";
import type { RemoteRateLimitStore } from "./remote-rate-limit-store.ts";
import { aggregateObservability } from "./remote-observability.ts";
import type { IncidentJournalSink } from "./remote-observability.ts";
import type { RemoteEvent } from "./remote-audit.ts";
export { isJsonContentType } from "../src/lib/json-content-type.ts";
export type { RemoteEvent } from "./remote-audit.ts";

type Credentials = { socket: string; token: string };
type UpstreamPath = "/api/v1/admin/access" | "/api/v1/management" | "/api/v1/status";
export type RemoteUpstreamGrant = Pick<Session, "grant" | "apiSession" | "apiCsrf">;
export type RemoteTransport = (path: UpstreamPath, method: "GET" | "POST", body?: string,
  session?: RemoteUpstreamGrant) => Promise<unknown>;
export interface RemoteOptions {
  origin: string;
  now?: () => number;
  // Non-sensitive outcome correlation only. Never pass account, cookie,
  // endpoint body, CSRF, upstream grant or token to this observer.
  diagnostic?: (requestId: string, outcome: "ok" | "refused" | "unavailable") => void;
  audit?: (event: RemoteEvent) => void;
  // The local operator can require synchronous durable writes before login.
  // A promise-based best-effort sink never satisfies strict audit mode.
  strictAudit?: boolean;
  auditHealthy?: () => boolean;
  // Optional disposable redacted timeline; never grants access to raw audit.
  incidentJournal?: IncidentJournalSink;
  // No login session can be created without an explicitly configured second factor.
  mfaVerify?: (actor: string, code: string, at: number) => boolean;
  // Only the isolated local gateway passes this pair, never Vite or the public API.
  passkeys?: { store: PasskeyStore; ceremonies: PasskeyCeremonies };
  // Production uses a private durable HMAC-keyed catalog across restarts.
  rateLimits?: RemoteRateLimitStore;
  // Optional in-process transport override for deterministic, socket-free tests.
  upstream?: typeof upstream;
}
type Session = {
  mfaVerified: true;
  actor: string;
  grant: string;
  apiSession: string;
  apiCsrf: string;
  csrf: string;
  created: number;
  used: number;
  pendingLogouts: number;
  passkeyEpoch: number;
};
type LoginCeremony = { issued: number; expires: number; previousKey: string | null };
type Challenge = LoginCeremony & { token: string };
type PasskeyPending = LoginCeremony & { actor: string; session: Session; challenge: string; csrf: string };
type Budget = { count: number; starts: number };

const prefix = "/remote/v1/";
const cookiePath = "/remote/v1";
const maxSessions = 4;
const idleTime = 2 * 60_000;
const absoluteTime = 10 * 60_000;
const remainingLifetime = (session: Session, at: number) =>
  Math.min(session.created + absoluteTime, session.used + idleTime) - at;
const challengeTime = 2 * 60_000;
const maxBody = 2048;
const maxCeremonyBody = 32768;
const upstreamTimeout = 4000;
const maxUpstreamBody = 65536;
const passkeyPost = new Set(["passkey/login/options", "passkey/login/finish", "passkey/enroll/options",
  "passkey/enroll/finish", "passkey/device/rename", "passkey/device/revoke"]);
const safePath = new Set(["challenge", "login", "session", "summary", "logout", "passkey/devices", ...passkeyPost]);
const object = (data: unknown): Record<string, unknown> => {
  if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error("Invalid response");
  return data as Record<string, unknown>;
};
const sameSecret = (a: string, b: string): boolean =>
  /^[0-9a-f]{64}$/.test(a) && /^[0-9a-f]{64}$/.test(b) &&
  timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
const loopback = (peer: string | undefined): boolean =>
  peer === "127.0.0.1" || peer === "::1" || peer === "::ffff:127.0.0.1";
const untrustedProxyHeader = (req: IncomingMessage): boolean =>
  Object.keys(req.headers).some((name) =>
    name === "authorization" || name === "proxy" || name === "proxy-authorization" ||
    name === "forwarded" || name === "x-real-ip" || name === "x-original-url" ||
    name === "x-rewrite-url" || name.startsWith("x-forwarded-"));
const cookie = (req: IncomingMessage, key: string): string => {
  const raw = req.headers.cookie;
  if (typeof raw !== "string" || raw.length > 1024) return "";
  const found = raw.split(";").map((part) => part.trim()).filter((part) => part.startsWith(key + "="));
  if (found.length !== 1) return "";
  return found[0]!.slice(key.length + 1);
};
const setCookie = (key: string, value: string, age: number): string =>
  key + "=" + value + "; Path=" + cookiePath + "; HttpOnly; Secure; SameSite=Strict; Max-Age=" + age;
const upstreamUnavailable = () => Object.assign(new Error("upstream_unavailable"), { status: 503 });

// Fixed upstream paths: a grant never becomes a general-purpose HTTP proxy.
async function upstream(config: Credentials, path: UpstreamPath,
  method: "GET" | "POST", body = "", session?: RemoteUpstreamGrant): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, string> = {
      Host: "localhost", Authorization: "Bearer " + config.token,
      Accept: "application/json", Connection: "close",
    };
    if (session) {
      headers["X-DC24H-Admin-Grant"] = session.grant;
      headers["X-DC24H-Session"] = session.apiSession;
      headers["X-DC24H-Csrf"] = session.apiCsrf;
    }
    if (method === "POST") {
      headers["Content-Type"] = "application/x-www-form-urlencoded";
      headers["Content-Length"] = String(Buffer.byteLength(body));
    }
    // The socket's idle timeout alone is not a total deadline: a peer that
    // trickles bytes could otherwise hold a private-API request indefinitely.
    const deadline = performance.now() + upstreamTimeout;
    const fail = (error: Error) => {
      reject(error);
      call.destroy();
    };
    const call = request({ socketPath: config.socket, path, method, agent: false, headers,
      signal: AbortSignal.timeout(upstreamTimeout) }, async (answer) => {
      // Preserve a denial even when the response has no usable JSON body.
      if (answer.statusCode !== 200) {
        fail(Object.assign(new Error("upstream_status"), { status: answer.statusCode ?? 503 }));
        return;
      }
      try {
        const value = await readPrivateApiJson(answer, maxUpstreamBody);
        if (performance.now() >= deadline) throw Error();
        resolve(value);
      } catch { fail(upstreamUnavailable()); }
    });
    call.on("error", () => fail(upstreamUnavailable()));
    call.end(body);
  });
}

export function remoteGateway(config: Credentials | RemoteTransport | null, options: RemoteOptions) {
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
  return async (req: IncomingMessage, res: ServerResponse) => {
    // Fresh for every HTTP attempt, even rejected methods and paths. Do not
    // derive this value from Host, Origin, actor ID or a forwarded header.
    requestIds.set(res, randomBytes(16).toString("hex"));
    const path = req.url ?? "";
    const method = req.method ?? "";
    const now = clock();
    prune(now);
    const name = path.startsWith(prefix) ? path.slice(prefix.length) : "";
    const post = name === "login" || name === "logout" || passkeyPost.has(name);
    const valid = safePath.has(name) && (post ? method === "POST" : method === "GET");
    // No query strings, normalized paths, wildcard methods or forwarding.
    if (!valid) { log("route_refused"); reply(res, 404, { error: "not_found" }); return; }
    const host = req.headers.host ?? "";
    if (!loopback(req.socket.remoteAddress) ||
      !/^(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?$/.test(host) ||
      (req.headers.origin && req.headers.origin !== options.origin) ||
      (req.headers["sec-fetch-site"] && !["same-origin", "none"].includes(String(req.headers["sec-fetch-site"]))) ||
      req.headers["x-dc24h-admin-grant"] || req.headers["x-dc24h-session"] ||
      req.headers["x-dc24h-csrf"] || untrustedProxyHeader(req) ||
      (post && req.headers.origin !== options.origin)) {
      log("route_refused"); reply(res, 403, { error: "forbidden" }); return;
    }
    if (!post && (req.headers["transfer-encoding"] ||
      (req.headers["content-length"] && req.headers["content-length"] !== "0"))) {
      reply(res, 400, { error: "bad_request" }); return;
    }
    if (!auditReady() || !rateLimiterReady()) {
      reply(res, 503, { error: "unavailable" }); return;
    }
    if (name === "challenge") {
      if (limited("challenge", 20, now) || challenges.size >= 128) {
        reply(res, 429, { error: "rate_limited" }); return;
      }
      const id = randomBytes(32).toString("hex");
      const token = randomBytes(32).toString("hex");
      challenges.set(id, { token, issued: now, expires: now + challengeTime, previousKey: active(req, now)?.[0] ?? null });
      reply(res, 200, { schema: 1, csrf: token }, [setCookie("dc24h_remote_init", id, 120)]);
      return;
    }
    if (name === "login") {
      // A challenge is one-use even if request framing or JSON is invalid.
      // Consumed cookies expire on their own. A response that deletes a shared
      // cookie could arrive after a newer challenge or login has replaced it.
      const init = cookie(req, "dc24h_remote_init");
      const challenge = challenges.get(init);
      challenges.delete(init);
      let fields: Record<string, unknown>;
      try { fields = object(await readBody(req)); }
      catch { reply(res, 400, { error: "bad_request" }); return; }
      const actor = fields.actor_id;
      const proof = fields.password;
      const otp = fields.otp;
      const csrf = req.headers["x-dc24h-remote-csrf"];
      if (typeof actor !== "string" || !/^[1-9]\d{0,18}$/.test(actor) ||
        BigInt(actor) > 9223372036854775807n ||
        typeof proof !== "string" || !proof.length || proof.length > 1024 ||
        typeof otp !== "string" || !/^\d{6}$/.test(otp) || Object.keys(fields).length !== 3 ||
        typeof csrf !== "string" || !challenge || !sameSecret(challenge.token, csrf) || !canCompleteLogin(req, challenge)) {
        log("login_refused"); reply(res, 403, { error: "login_refused" }); return;
      }
      const attemptAt = clock();
      if (limited("login:global", 12, attemptAt) || limited("login:" + actor, 4, attemptAt)) {
        log("login_refused"); reply(res, 429, { error: "rate_limited" }); return;
      }
      if (!config) { reply(res, 503, { error: "unavailable" }); return; }
      try {
        const session = await provePassword(actor, proof);
        if (!canCompleteLogin(req, challenge)) throw new Error("login_context_changed");
        const key = randomBytes(32).toString("hex");
        if (!options.mfaVerify) {
          const fault = new Error("mfa_not_configured") as Error & { status: number };
          fault.status = 503;
          throw fault;
        }
        let verified = false;
        try { verified = options.mfaVerify(actor, otp, clock()); }
        catch {
          const fault = new Error("mfa_unavailable") as Error & { status: number };
          fault.status = 503;
          throw fault;
        }
        if (!verified) { log("mfa_refused"); throw new Error("mfa_refused"); }
        if (!canCompleteLogin(req, challenge)) throw new Error("login_context_changed");
        // Begin the session only after the asynchronous proof and permission
        // recheck succeed. A slow upstream must not issue an expired cookie.
        session.created = clock();
        session.used = session.created;
        // Re-authentication replaces the session presented by this browser;
        // a previously issued cookie must never remain usable in parallel.
        if (challenge.previousKey !== null) sessions.delete(challenge.previousKey);
        if (sessions.size >= maxSessions) sessions.delete(sessions.keys().next().value!);
        sessions.set(key, session);
        const mfaLogged = log("mfa_ok"), loginLogged = log("login_ok");
        if (options.strictAudit && (!mfaLogged || !loginLogged)) {
          // A successful login must never be issued without its durable
          // authentication records; revoke the just-created session.
          sessions.delete(key);
          reply(res, 503, { error: "unavailable" });
          return;
        }
        replySession(res, session, session.created, [setCookie("dc24h_remote", key, absoluteTime / 1000)]);
      } catch (error) {
        const status = (error as { status?: number } | null)?.status;
        const outage = typeof status === "number" && status >= 500;
        if (!outage) log("login_refused");
        reply(res, status === 429 ? 429 : outage ? 503 : 403,
          { error: status === 429 ? "rate_limited" : outage ? "unavailable" : "login_refused" });
      }
      return;
    }
    if (name.startsWith("passkey/")) {
      const p = options.passkeys;
      if (!p || !p.store.healthy()) {
        sessions.clear(); passkeyLogins.clear(); enrollments.clear();
        reply(res, 503, { error: "unavailable" }); return;
      }
      // Challenge-based password proof is mandatory to obtain a C++ grant.
      // Passkeys replace TOTP here, not the C++ password authorization boundary.
      if (name === "passkey/login/options") {
        const init = cookie(req, "dc24h_remote_init");
        const initial = challenges.get(init);
        challenges.delete(init);
        let fields: Record<string, unknown>;
        try { fields = object(await readBody(req)); }
        catch { reply(res, 400, { error: "bad_request" }); return; }
        const actor = fields.actor_id, proof = fields.password;
        const csrf = req.headers["x-dc24h-remote-csrf"];
        if (typeof actor !== "string" || !/^[1-9]\d{0,18}$/.test(actor) ||
            BigInt(actor) > 9223372036854775807n || typeof proof !== "string" ||
            !proof || proof.length > 1024 || Object.keys(fields).length !== 2 ||
            typeof csrf !== "string" || !initial || !sameSecret(initial.token, csrf) || !canCompleteLogin(req, initial)) {
          log("passkey_login_refused"); reply(res, 403, { error: "login_refused" }); return;
        }
        const attemptAt = clock();
        if (limited("login:global", 12, attemptAt) || limited("login:" + actor, 4, attemptAt) || passkeyLogins.size >= 64) {
          reply(res, 429, { error: "rate_limited" }); return;
        }
        try {
          const session = await provePassword(actor, proof);
          if (!canCompleteLogin(req, initial)) throw Error();
          const opts = await p.ceremonies.beginLogin(actor);
          if (!opts || !canCompleteLogin(req, initial) || !auditReady() || !rateLimiterReady() ||
              session.passkeyEpoch !== p.store.epoch(actor) || passkeyLogins.size >= 64) throw Error();
          const token = randomBytes(32).toString("hex");
          const issued = clock();
          passkeyLogins.set(token, { actor, session, challenge: opts.challenge, csrf: initial.token,
            issued, expires: issued + 60_000, previousKey: initial.previousKey });
          reply(res, 200, opts, [setCookie("dc24h_remote_passkey", token, 60)]);
        } catch {
          log("passkey_login_refused"); reply(res, 403, { error: "login_refused" });
        }
        return;
      }
      if (name === "passkey/login/finish") {
        const token = cookie(req, "dc24h_remote_passkey");
        const pending = passkeyLogins.get(token);
        passkeyLogins.delete(token); // consume before parsing/awaiting verification
        const csrf = req.headers["x-dc24h-remote-csrf"];
        if (!pending || typeof csrf !== "string" || !sameSecret(pending.csrf, csrf) || !canCompleteLogin(req, pending)) {
          log("passkey_login_refused"); reply(res, 403, { error: "login_refused" }); return;
        }
        try {
          const fields = object(await readBody(req, maxCeremonyBody));
          if (Object.keys(fields).length !== 1 || !fields.response || typeof fields.response !== "object" ||
              !canCompleteLogin(req, pending)) throw Error();
          const verified = await p.ceremonies.finishLogin(pending.actor, pending.challenge,
            fields.response as Parameters<PasskeyCeremonies["finishLogin"]>[2], clock(),
            () => canCompleteLogin(req, pending) && auditReady() && rateLimiterReady() &&
              pending.session.passkeyEpoch === p.store.epoch(pending.actor));
          // Verification may await an authenticator or crypto worker. A
          // challenge that expires during that wait cannot mint a session.
          if (!verified || !canCompleteLogin(req, pending)) throw Error();
          const key = randomBytes(32).toString("hex");
          if (await authorized(key, pending.session) !== "ok" ||
              !canCompleteLogin(req, pending) ||
              pending.session.passkeyEpoch !== p.store.epoch(pending.actor)) throw Error();
          pending.session.created = clock(); pending.session.used = pending.session.created;
          if (pending.previousKey !== null) sessions.delete(pending.previousKey);
          if (sessions.size >= maxSessions) sessions.delete(sessions.keys().next().value!);
          sessions.set(key, pending.session);
          if (!log("passkey_login_ok") || !log("login_ok")) {
            if (options.strictAudit) throw Error("audit_unavailable");
          }
          replySession(res, pending.session, pending.session.created,
            [setCookie("dc24h_remote", key, absoluteTime / 1000)]);
        } catch {
          // If a post-verification audit failed, revoke the newly-created
          // slot rather than leave a live cookie with unlogged authority.
          for (const [id, s] of sessions) if (s === pending.session) sessions.delete(id);
          log("passkey_login_refused"); reply(res, 403, { error: "login_refused" });
        }
        return;
      }
      const entry = active(req, clock());
      if (!entry) { reply(res, 401, { error: "unauthorized" }); return; }
      const [key, session] = entry;
      const checked = await authorized(key, session, true);
      if (checked !== "ok" || sessions.get(key) !== session) {
        reply(res, checked === "unavailable" ? 503 : 403, { error: checked === "unavailable" ? "unavailable" : "forbidden" }); return;
      }
      if (expired(session, clock())) {
        sessions.delete(key);
        reply(res, 401, { error: "unauthorized" }); return;
      }
      if (name === "passkey/devices") {
        try {
          const devices = p.store.forActor(session.actor).map(c => ({
            id: c.id, name: c.name, device_type: c.deviceType, backed_up: c.backedUp,
            created_at: c.createdAt, last_used_at: c.lastUsedAt,
          }));
          // Reading and verifying the catalog can outlast the session.
          const at = clock();
          if (expired(session, at)) {
            sessions.delete(key);
            reply(res, 401, { error: "unauthorized" }); return;
          }
          reply(res, 200, { schema: 1, devices }, [], remainingLifetime(session, at));
        } catch { reply(res, 503, { error: "unavailable" }); }
        return;
      }
      const csrf = req.headers["x-dc24h-remote-csrf"];
      if (typeof csrf !== "string" || !sameSecret(session.csrf, csrf)) {
        reply(res, 403, { error: "csrf_required" }); return;
      }
      // Every credential mutation requires a freshly authenticated browser
      // session. No password-only bypass and no cross-account device ID.
      if (!freshDeviceSession(key, session, clock())) {
        reply(res, 403, { error: "fresh_login_required" }); return;
      }
      if (name === "passkey/enroll/options") {
        try {
          const fields = object(await readBody(req));
          const sessionCurrent = () => freshDeviceSession(key, session, clock()) &&
            session.passkeyEpoch === p.store.epoch(session.actor);
          if (Object.keys(fields).length || !sessionCurrent() ||
              await authorized(key, session, true) !== "ok" || !sessionCurrent() ||
              enrollments.size >= 64 || limited("passkey:enroll:" + session.actor, 5, clock())) throw Error();
          const opts = await p.ceremonies.beginEnrollment(session.actor);
          // Ceremony creation may wait on a device or disk. Revocation,
          // logout and permission changes during that wait cancel the result.
          if (!sessionCurrent() || enrollments.size >= 64 ||
              await authorized(key, session, true) !== "ok" || !sessionCurrent()) throw Error();
          enrollments.set(key, { challenge: opts.challenge, expires: clock() + 60_000, session });
          reply(res, 200, opts);
        } catch { log("passkey_enroll_refused"); reply(res, 403, { error: "enrollment_refused" }); }
        return;
      }
      if (name === "passkey/enroll/finish") {
        const pending = enrollments.get(key);
        enrollments.delete(key); // one use, including invalid payloads
        let persisted = false;
        let beforeIds: Set<string> | undefined;
        let catalogReadAttempted = false;
        try {
          if (!pending || pending.session !== session) throw Error();
          const sessionCurrent = () => {
            const at = clock();
            return pending.expires > at && freshDeviceSession(key, session, at);
          };
          if (!sessionCurrent()) throw Error();
          // The ceremony may write the credential and *then* reject/throw
          // (e.g. a verifier exception after a durable disk write). Compare
          // the active catalog on failure, not just its returned boolean.
          catalogReadAttempted = true;
          beforeIds = new Set(p.store.forActor(session.actor).map(c => c.id));
          const fields = object(await readBody(req, maxCeremonyBody));
          if (Object.keys(fields).length !== 1 || !fields.response || typeof fields.response !== "object" ||
              !sessionCurrent()) throw Error();
          const result = await p.ceremonies.finishEnrollment(session.actor, pending.challenge,
            fields.response as Parameters<PasskeyCeremonies["finishEnrollment"]>[2], clock(),
            async persist => {
              if (!sessionCurrent() || await authorized(key, session, true) !== "ok" || !sessionCurrent())
                return false;
              if (options.strictAudit && !log("passkey_enroll_intent")) throw Error("audit_unavailable");
              if (!sessionCurrent()) return false;
              persist();
              persisted = true;
              return true;
            });
          // The credential write is durable before the post-ceremony checks
          // and audit outcome. If either fails, the HTTP response may be 403,
          // but every old actor session must still lose authority.
          if (!result || !persisted || !sessionCurrent()) throw Error();
          if (!log("passkey_enrolled") && options.strictAudit) throw Error("audit_unavailable");
          const rotated = rotateSession(key, session, true);
          reply(res, 200, { schema: 1, enrolled: true, csrf: rotated.csrf }, [rotated.cookie]);
        } catch {
          let credentialChangedOrUnknown = persisted || (catalogReadAttempted && beforeIds === undefined);
          try {
            if (beforeIds && p.store.forActor(session.actor).some(c => !beforeIds!.has(c.id)))
              credentialChangedOrUnknown = true;
          } catch {
            // Corrupt/unreadable state is an outage, never a reason to keep
            // old authority. Other actors are conservatively revoked too.
            sessions.clear(); credentialChangedOrUnknown = true;
          }
          if (credentialChangedOrUnknown)
            for (const [id, old] of sessions) if (old.actor === session.actor) sessions.delete(id);
          log("passkey_enroll_refused"); reply(res, 403, { error: "enrollment_refused" });
        }
        return;
      }
      if (name === "passkey/device/rename" || name === "passkey/device/revoke") {
        try {
          const fields = object(await readBody(req));
          // The body may have been streamed while logout, role revocation or
          // another credential mutation invalidated the caller's session.
          // In particular, a C++ grant may be revoked without a concurrent
          // browser request to invalidate our local session map. Recheck the
          // authoritative grant *after* receiving the body, immediately before
          // touching the credential catalog.
          if (await authorized(key, session, true) !== "ok" || !freshDeviceSession(key, session, clock()))
            throw Error();
          if (limited("passkey:device:" + session.actor, 10, clock())) throw Error();
          if (typeof fields.id !== "string" ||
              Object.keys(fields).length !== (name.endsWith("rename") ? 2 : 1)) throw Error();
          if (name.endsWith("rename")) {
            if (typeof fields.name !== "string" || !p.store.rename(session.actor, fields.id, fields.name)) throw Error();
            if (!log("passkey_device_renamed") && options.strictAudit) throw Error();
            const rotated = rotateSession(key, session);
            reply(res, 200, { schema: 1, renamed: true, csrf: rotated.csrf }, [rotated.cookie]);
          } else {
            if (!p.store.get(session.actor, fields.id) || (options.strictAudit && !log("passkey_revoke_intent"))) throw Error();
            if (!p.store.revoke(session.actor, fields.id, clock())) throw Error();
            for (const [id, s] of sessions) if (s.actor === session.actor) sessions.delete(id);
            if (!log("passkey_revoked") && options.strictAudit) throw Error();
            reply(res, 200, { schema: 1, revoked: true });
          }
        } catch { reply(res, 403, { error: "device_refused" }); }
        return;
      }
    }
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
  };
}
