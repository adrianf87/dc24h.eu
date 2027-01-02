import { isSafeMailbox } from "./public-msmtp.ts";
import { opaque, registrationTermsVersion, validToken } from "./stage4-store.ts";
import type { Stage4Store } from "./stage4-store.ts";
import type { IncomingMessage, ServerResponse } from "node:http";
import { PublicUpstreamError } from "./public-backend.ts";
import { readAdminInput } from "./public-admin.ts";
import { passwordOK, type PublicDatabaseState, strongPassword, type SubmittedCsrf, usernameOK } from "./public-database-state.ts";
import { body, exactFields, initialCookie, pendingCookie, sessionCookie } from "./public-gateway-http.ts";

export const accountEntryRoutes = new Set([
  "challenge", "appeal", "login/send", "register/send", "login/verify", "register/verify", "password/reset/send", "password/reset/confirm",
]);
export function createAccountEntryRoutes(state: PublicDatabaseState) {
  const {
    backend, clear, cookie, db, deliver, deliverReset, initials, limited, minutes, now,
    readSiteCookie, reply, sessionOutput, takeInitial, trackDelivery, transport,
  } = state;
  let activeRegistrations = 0;
  return async (req: IncomingMessage, res: ServerResponse, endpoint: string,
    ip: string, supplied: SubmittedCsrf) => {
    const rateLimited = () => reply(res, 429, { error: "rate_limited" });
    if (endpoint === "challenge") {
      const t = now();
      for (const [key, expiry] of initials) if (expiry <= t) initials.delete(key);
      if (!await limited(endpoint, ip, 120, 20) || initials.size >= 128) return rateLimited();
      const token = opaque();
      initials.set(token, t + minutes);
      return reply(res, 200, { schema: 1, csrf: db.csrf("init", token), ...transport },
        [cookie(initialCookie, token, 60)]);
    }
    if (endpoint === "appeal") {
      if (!takeInitial(req, supplied)) return reply(res, 403, { error: "csrf_required" });
      if (!await limited(endpoint, ip, 60, 6)) return rateLimited();
      const data = await body(req).catch(() => null);
      const input = data && readAdminInput({ ...data, operation: "appeals.public" });
      if (!input) return reply(res, 400, { error: "bad_request" });
      const result = input.parse(await backend.adminOperation(input.operation,input.values,""));
      return reply(res, 200, { schema: 1, data: result });
    }
    if (endpoint === "login/send" || endpoint === "register/send") {
      if (!takeInitial(req, supplied))
        return reply(res, 403, { error: "csrf_required" });
      const registration = endpoint === "register/send";
      const data = await body(req).catch(() => null);
      if (registration && data && data.termsVersion !== registrationTermsVersion)
        return reply(res, 400, { error: "terms_required" });
      const fields = registration ? ["username", "password", "email", "termsVersion"] : ["username", "password"];
      if (!data || !exactFields(data, fields) || !usernameOK(data.username) ||
          (registration ? !strongPassword(data.password) || !isSafeMailbox(data.email) : !passwordOK(data.password)))
        return reply(res, 400, { error: "bad_request" });
      const nameKey = data.username.toLowerCase();
      const email = registration ? (data.email as string).toLowerCase() : "";
      const extras: [string, number, number][] = [[endpoint + ":name:" + nameKey, 4, minutes]];
      if (registration) extras.push([endpoint + ":email:" + email, 2, 5 * minutes]);
      if (!await limited(endpoint, ip, 16, 6, extras)) return rateLimited();
      if (registration) {
        if (activeRegistrations >= 4) return rateLimited();
        // Reserve capacity through credential preparation, database work and email delivery.
        activeRegistrations++;
        let attempt: Awaited<ReturnType<Stage4Store["beginRegistration"]>> = null;
        try {
          const verifier = await backend.prepare(data.username, data.password as string);
          attempt = verifier && email !== "admin@dc24h.eu" && !["administrator", "owner"].includes(nameKey) ?
            await db.beginRegistration(data.username, email, verifier, registrationTermsVersion) : null;
          const token = attempt?.ticket ?? opaque();
          // The HTTP result is identical for duplicate names and email addresses.
          return reply(res, 200, { schema: 1, csrf: db.csrf("register", token), expires_in: 300 },
            [clear(initialCookie), cookie(pendingCookie, token, 300)]);
        } finally {
          // A challenge can verify after the mail transport accepts it.
          if (attempt) {
            trackDelivery(deliver(attempt.ticket, email, attempt.code).catch(() => {}).finally(() => activeRegistrations--));
          } else {
            activeRegistrations--;
          }
        }
      }
      const identity = await backend.prove(data.username, data.password as string);
      const attempt = identity && await db.beginLogin(identity);
      if (!attempt || !await deliver(attempt.ticket, attempt.email, attempt.code))
        return reply(res, 403, { error: "login_refused" }, [clear(initialCookie), clear(pendingCookie)]);
      return reply(res, 200, { schema: 1, sent: true, csrf: db.csrf("login", attempt.ticket),
        expires_in: Math.ceil((attempt.expires - now()) / 1000) },
        [clear(initialCookie), cookie(pendingCookie, attempt.ticket, 300)]);
    }
    if (endpoint === "login/verify" || endpoint === "register/verify") {
      const registration = endpoint === "register/verify";
      const ticket = readSiteCookie(req, pendingCookie);
      if (!validToken(ticket) || !db.isCsrf(registration ? "register" : "login", ticket, supplied))
        return reply(res, 403, { error: "csrf_required" });
      const data = await body(req).catch(() => null);
      if (!data || !exactFields(data, ["code"]) || typeof data.code !== "string" || !/^\d{8}$/.test(data.code))
        return reply(res, 400, { error: "bad_request" });
      if (!await limited(endpoint, ip, 120, 25)) return rateLimited();
      const approved = await db.verify(ticket, data.code, registration);
      if (!approved) return reply(res, 403, { error: "code_refused" });
      if ("registered" in approved)
        return reply(res, 200, { schema: 1, registered: true }, [clear(pendingCookie)]);
      return reply(res, 200, sessionOutput(approved, approved.idleSeconds),
        [clear(pendingCookie), cookie(sessionCookie, approved.token, approved.idleSeconds)]);
    }
    if (endpoint === "password/reset/send" || endpoint === "password/reset/confirm") {
      if (!takeInitial(req, supplied)) return reply(res, 403, { error: "csrf_required" });
      const data = await body(req).catch(() => null);
      if (endpoint === "password/reset/send") {
        if (!data || !exactFields(data, ["username"]) || !usernameOK(data.username))
          return reply(res, 400, { error: "bad_request" });
        if (!await limited(endpoint, ip, 16, 5,
          [[endpoint + ":name:" + data.username.toLowerCase(), 3, 5 * minutes]])) return rateLimited();
        // Account lookup and SMTP run after the same response for every login.
        reply(res, 202, { schema: 1, accepted: true }, [clear(initialCookie)]);
        trackDelivery(deliverReset(data.username).catch(() => {
          process.stderr.write("[stage4] Password reset processing failed\n");
        }));
        return;
      }
      if (!data || !exactFields(data, ["token", "password"]) || !validToken(data.token))
        return reply(res, 400, { error: "bad_request" });
      if (!strongPassword(data.password)) return reply(res, 400, { error: "password_refused" });
      if (!await limited(endpoint, ip, 100, 15)) return rateLimited();
      try {
        await backend.resetPassword(data.token, data.password);
      } catch (error) {
        if (error instanceof PublicUpstreamError && error.status === 403 && error.code === "reset_refused")
          return reply(res, 403, { error: "reset_refused" });
        if (error instanceof PublicUpstreamError && error.status === 400 && error.code === "password_refused")
          return reply(res, 400, { error: "password_refused" });
        if (error instanceof PublicUpstreamError && error.code === "outcome_unknown")
          return reply(res, 503, { error: "outcome_unknown" });
        if (error instanceof PublicUpstreamError && error.code === "unavailable")
          return reply(res, 503, { error: "unavailable" });
        throw error;
      }
      return reply(res, 200, { schema: 1, changed: true },
        [clear(initialCookie), clear(sessionCookie), clear(pendingCookie)]);
    }
    return reply(res, 404, { error: "not_found" });
  };
}
