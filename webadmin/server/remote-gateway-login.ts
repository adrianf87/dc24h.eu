import { randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { type RemoteGatewayState } from "./remote-gateway-state.ts";
import { absoluteTime, challengeTime, cookie, maxSessions, object, sameSecret, setCookie } from "./remote-gateway-http.ts";

export async function handleRemoteLogin(state: RemoteGatewayState, req: IncomingMessage, res: ServerResponse,
  name: string, now: number) {
  const {
    active, canCompleteLogin, challenges, clock, config, limited, log, options, provePassword,
    readBody, reply, replySession, sessions,
  } = state;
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
}
