import type { IncomingMessage, ServerResponse } from "node:http";
import type { PublicBackend, PublicBackendGrant } from "./public-backend.ts";
import { createPublicEmailCodeGate, PUBLIC_WEBADMIN_ORIGIN } from "./public-email-code.ts";
import type { RemoteRateLimitStore } from "./remote-rate-limit-store.ts";
import type { RemoteEvent } from "./remote-gateway.ts";
import { accountPassword } from "../src/lib/account-password.ts";
import { body, clear, cookie, exactFields, initialCookie, internalHost, pendingCookie, prefix, readCookie, routes, sameSecret, secret, sessionCookie, ttl, validActor } from "./public-gateway-http.ts";
export { databasePublicGateway } from "./public-database-gateway.ts";

type Session = {
  key: string; actor: string; csrf: string; grant: PublicBackendGrant;
  created: number; used: number;
};
type Pending = { csrf: string; issued: number; expires: number };
type PublicRateLimiter = Pick<RemoteRateLimitStore, "healthy" | "hit">;
export type PublicGatewayDependencies = {
  backend: Pick<PublicBackend, "verifyNamedPassword" | "verifyPassword" | "reauthorize" | "summary">;
  email: { healthy(): boolean; forActor(actor: string): string | null };
  sendCode(email: string, code: string): Promise<boolean>;
  limiter: PublicRateLimiter;
  auditHealthy(): boolean;
  audit(event: RemoteEvent): void;
  now?: () => number;
};

export function publicGateway(deps: PublicGatewayDependencies) {
  const clock = deps.now ?? Date.now;
  const sessions = new Map<string, Session>();
  const challenges = new Map<string, Pending>();
  const pending = new Map<string, Pending>();
  const prune = (at: number) => {
    for (const [id, s] of sessions) if (at < s.created || at < s.used ||
      s.created + ttl.absolute <= at || s.used + ttl.idle <= at) sessions.delete(id);
    for (const [id, c] of challenges) if (at < c.issued || at >= c.expires) challenges.delete(id);
    for (const [id, c] of pending) if (at < c.issued || at >= c.expires) pending.delete(id);
  };
  const revokeActor = (actor: string) => {
    for (const [id, s] of sessions) if (s.actor === actor) sessions.delete(id);
  };
  const gate = createPublicEmailCodeGate<PublicBackendGrant, Session>({
    verifyPassword: deps.backend.verifyPassword,
    verifiedEmail: actor => deps.email.forActor(actor),
    sendCode: deps.sendCode,
    reauthorize: deps.backend.reauthorize,
    issueSession: async grant => {
      if (!deps.email.healthy()) return null;
      const now = clock();
      const session: Session = { key: secret(), csrf: secret(), actor: grant.actor,
        grant, created: now, used: now };
      if (sessions.size >= 8) sessions.delete(sessions.keys().next().value!);
      sessions.set(session.key, session);
      return session;
    },
    now: clock,
  });
  const reply = (res: ServerResponse, status: number, data: unknown, cookies: string[] = []) => {
    if (res.writableEnded || res.destroyed) return;
    res.writeHead(status, {
      "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex, nofollow",
      "Pragma": "no-cache", "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
      "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
      "Cross-Origin-Resource-Policy": "same-origin",
      ...(status === 429 ? { "Retry-After": "60" } : {}),
      ...(cookies.length ? { "Set-Cookie": cookies } : {}),
    });
    res.end(JSON.stringify(data));
  };
  const trusted = (req: IncomingMessage, post: boolean) => {
    if (!["127.0.0.1", "::ffff:127.0.0.1"].includes(req.socket.remoteAddress ?? "") ||
        req.headers.host !== internalHost ||
        (req.headers.origin && req.headers.origin !== PUBLIC_WEBADMIN_ORIGIN) ||
        (post && req.headers.origin !== PUBLIC_WEBADMIN_ORIGIN) ||
        (req.headers["sec-fetch-site"] &&
          !["same-origin", "none"].includes(String(req.headers["sec-fetch-site"])))) return false;
    return !Object.keys(req.headers).some(name =>
      ["authorization", "proxy", "proxy-authorization", "forwarded", "x-real-ip",
        "x-original-url", "x-rewrite-url", "x-dc24h-admin-grant",
        "x-dc24h-session", "x-dc24h-csrf"].includes(name) || name.startsWith("x-forwarded-"));
  };
  const active = (req: IncomingMessage, at: number): Session | null => {
    const key = readCookie(req, sessionCookie);
    if (!/^[0-9a-f]{64}$/.test(key)) return null;
    const session = sessions.get(key);
    if (!session || at < session.created || at < session.used ||
        session.created + ttl.absolute <= at || session.used + ttl.idle <= at) {
      sessions.delete(key); return null;
    }
    return session;
  };
  const csrf = (req: IncomingMessage, expected: string) =>
    sameSecret(req.headers["x-dc24h-stage4-csrf"], expected);

  return async (req: IncomingMessage, res: ServerResponse) => {
    const raw = req.url ?? "";
    const endpoint = raw.startsWith(prefix) ? raw.slice(prefix.length) : "";
    const method = routes.get(endpoint);
    if (!method || req.method !== method) { reply(res, 404, { error: "not_found" }); return; }
    if (!trusted(req, method === "POST")) { reply(res, 403, { error: "forbidden" }); return; }
    if (method === "GET" && (req.headers["transfer-encoding"] ||
        (req.headers["content-length"] && req.headers["content-length"] !== "0"))) {
      reply(res, 400, { error: "bad_request" }); return;
    }
    const now = clock(); prune(now);
    try {
      if (!deps.auditHealthy() || !deps.limiter.healthy() || !deps.email.healthy())
        throw Error("security_unavailable");
    } catch {
      sessions.clear(); challenges.clear(); pending.clear();
      reply(res, 503, { error: "unavailable" }, [clear(sessionCookie)]); return;
    }
    const limited = (bucket: string, limit: number) => {
      try { return deps.limiter.hit(bucket, limit, now); }
      catch { throw Error("limiter_unavailable"); }
    };
    try {
      if (endpoint === "challenge") {
        if (limited("stage4:challenge", 20) || challenges.size >= 64) {
          reply(res, 429, { error: "rate_limited" }); return;
        }
        const id = secret(), token = secret();
        challenges.set(id, { csrf: token, issued: now, expires: now + ttl.initial });
        reply(res, 200, { schema: 1, csrf: token }, [cookie(initialCookie, id, 60)]);
        return;
      }
      if (endpoint === "login/send") {
        sessions.delete(readCookie(req, sessionCookie));
        const init = readCookie(req, initialCookie);
        const original = challenges.get(init);
        challenges.delete(init);
        const oldCookies = [clear(initialCookie), clear(sessionCookie)];
        let data: Record<string, unknown>;
        try { data = await body(req); }
        catch { reply(res, 400, { error: "bad_request" }, oldCookies); return; }
        if (!original || clock() < original.issued || clock() >= original.expires ||
            !csrf(req, original.csrf) || !exactFields(data, ["actor_id", "password"]) ||
            !validActor(data.actor_id) || typeof data.password !== "string" ||
            !accountPassword(data.password)) {
          deps.audit("login_refused");
          reply(res, 403, { error: "login_refused" }, oldCookies); return;
        }
        if (limited("stage4:global", 12) || limited("stage4:actor:" + data.actor_id, 4) ||
            pending.size >= 32) {
          reply(res, 429, { error: "rate_limited" }, oldCookies); return;
        }
        const sent = await gate.begin(data.actor_id, data.password);
        if (!sent || clock() >= original.expires) {
          if (sent) gate.cancel(sent.ticket);
          deps.audit("login_refused");
          reply(res, 403, { error: "login_refused" }, oldCookies); return;
        }
        const issued = clock(), pendingCsrf = secret();
        pending.set(sent.ticket, { csrf: pendingCsrf, issued, expires: issued + ttl.pending });
        reply(res, 200, { schema: 1, sent: true, csrf: pendingCsrf,
          expires_in: Math.min(sent.expires_in, 300) },
          [...oldCookies, cookie(pendingCookie, sent.ticket, 300)]);
        return;
      }
      if (endpoint === "login/verify") {
        const ticket = readCookie(req, pendingCookie);
        const attempt = pending.get(ticket);
        let data: Record<string, unknown>;
        try { data = await body(req); }
        catch { reply(res, 400, { error: "bad_request" }); return; }
        if (!attempt || clock() < attempt.issued || clock() >= attempt.expires ||
            !csrf(req, attempt.csrf) || !exactFields(data, ["code"]) ||
            typeof data.code !== "string" || !/^[0-9]{8}$/.test(data.code)) {
          deps.audit("mfa_refused"); reply(res, 403, { error: "code_refused" }); return;
        }
        if (limited("stage4:verify", 60)) {
          reply(res, 429, { error: "rate_limited" }); return;
        }
        const session = await gate.finish(ticket, data.code);
        if (!session || clock() >= attempt.expires ||
            sessions.get(session.key) !== session || !await deps.backend.reauthorize(session.grant)) {
          if (session) sessions.delete(session.key);
          deps.audit("mfa_refused"); reply(res, 403, { error: "code_refused" }); return;
        }
        pending.delete(ticket);
        try { deps.audit("mfa_ok"); deps.audit("login_ok"); }
        catch { sessions.delete(session.key); throw Error("audit_unavailable"); }
        reply(res, 200, { schema: 1, authenticated: true, role: session.grant.role,
          csrf: session.csrf, expires_in: 600 },
          [clear(pendingCookie), cookie(sessionCookie, session.key, 600)]);
        return;
      }
      const session = active(req, clock());
      if (!session) { reply(res, 401, { error: "unauthorized" }, [clear(sessionCookie)]); return; }
      if (!await deps.backend.reauthorize(session.grant) || sessions.get(session.key) !== session) {
        sessions.delete(session.key); deps.audit("session_revoked");
        reply(res, 403, { error: "forbidden" }, [clear(sessionCookie)]); return;
      }
      if (method === "POST" && !csrf(req, session.csrf)) {
        reply(res, 403, { error: "csrf_required" }); return;
      }
      if (endpoint === "logout" || endpoint === "sessions/revoke") {
        const data = await body(req);
        if (!exactFields(data, [])) { reply(res, 400, { error: "bad_request" }); return; }
        if (endpoint === "sessions/revoke") {
          if (clock() - session.created > 60_000) {
            reply(res, 403, { error: "fresh_login_required" }); return;
          }
          revokeActor(session.actor); deps.audit("session_revoked");
        } else { sessions.delete(session.key); deps.audit("logout"); }
        reply(res, 200, { schema: 1, authenticated: false }, [clear(sessionCookie)]);
        return;
      }
      if (endpoint === "summary") {
        const summary = await deps.backend.summary(session.grant);
        const at = clock();
        if (sessions.get(session.key) !== session || at < session.created || at < session.used ||
            session.created + ttl.absolute <= at || session.used + ttl.idle <= at ||
            !await deps.backend.reauthorize(session.grant)) throw Error("session_revoked");
        session.used = clock();
        reply(res, 200, { schema: 1, summary }); return;
      }
      session.used = clock();
      reply(res, 200, { schema: 1, authenticated: true, role: session.grant.role,
        csrf: session.csrf, expires_in: Math.max(0, Math.floor(Math.min(
          session.created + ttl.absolute - session.used, ttl.idle) / 1000)) });
    } catch {
      sessions.clear();
      reply(res, 503, { error: "unavailable" }, [clear(sessionCookie)]);
    }
  };
}
