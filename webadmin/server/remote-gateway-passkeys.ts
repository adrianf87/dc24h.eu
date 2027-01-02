import { randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { PasskeyCeremonies } from "./remote-webauthn.ts";
import { type RemoteGatewayState } from "./remote-gateway-state.ts";
import { absoluteTime, cookie, maxCeremonyBody, maxSessions, object, remainingLifetime, sameSecret, setCookie } from "./remote-gateway-http.ts";
import { handleRemoteSession } from "./remote-gateway-session.ts";

export async function handleRemotePasskeys(state: RemoteGatewayState, req: IncomingMessage, res: ServerResponse,
  name: string, now: number) {
  const {
    active, auditReady, authorized, canCompleteLogin, challenges, clock, enrollments, expired,
    freshDeviceSession, limited, log, options, passkeyLogins, provePassword, rateLimiterReady,
    readBody, reply, replySession, rotateSession, sessions,
  } = state;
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

  return handleRemoteSession(state, req, res, name, now);
}
