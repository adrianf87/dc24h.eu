import { isIP } from "node:net";
import type { Identity, Stage4Store } from "./stage4-store.ts";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { HubRead, PublicBackend } from "./public-backend.ts";
import { PUBLIC_WEBADMIN_ORIGIN } from "./public-email-code.ts";
import { isWebAdminOrigin } from "./stage4-apache-site.ts";
import { accountPassword } from "../src/lib/account-password.ts";
import type { Stage4Capabilities } from "../src/lib/stage4-capabilities.ts";
import { formatCookie, initialCookie, internalHost, readCookie, routes, sessionCookie } from "./public-gateway-http.ts";

export const registrationRoutes = new Map([...routes,
  ["register/send", "POST"], ["register/verify", "POST"], ["password/change", "POST"],
  ["password/reset/send", "POST"], ["password/reset/confirm", "POST"],
  ["identity-summary", "GET"], ["admin", "POST"], ["appeal", "POST"], ["tls/renewal", "GET"], ["tls/renewal/check", "POST"], ["tls/renewal/run", "POST"],
  ["maxminddb", "GET"], ["maxminddb/automatic", "POST"]]);
export const hubReads = new Map<string, HubRead>([
  ["hub/health", "health"], ["hub/ready", "ready"],
  ["hub/status", "status"], ["hub/users", "users"],
]);
for (const path of hubReads.keys()) registrationRoutes.set(path, "GET");
export const usernameOK = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(value);
export const passwordOK = accountPassword;
export const strongPassword = (value: unknown): value is string =>
  passwordOK(value) && new Set(value).size >= 8 &&
  !/^(?:password|administrator|changeme|qwerty|1234)[0-9!@#$._-]*$/i.test(value);

export type DatabaseGateway = {
  db: Stage4Store;
  backend: Pick<PublicBackend, "prove" | "prepare" | "change" | "resetPassword" | "health" |
    "identitySummary" | "hubRead" | "adminOperation" | "tlsRenewal" | "maxminddb">;
  sendCode(email: string, code: string): Promise<boolean>;
  sendResetLink(email: string, link: string): Promise<boolean>;
  now?: () => number;
  origin?: string;
  allowHttp?: boolean;
  capabilities?: Stage4Capabilities;
  trackDelivery?: (task: Promise<unknown>) => void;
};

export type ActivePublicSession = NonNullable<Awaited<ReturnType<Stage4Store["session"]>>>;
export type SubmittedCsrf = IncomingMessage["headers"][string];

export function createPublicDatabaseState({ db, backend, sendCode, sendResetLink, now = Date.now,
  origin = PUBLIC_WEBADMIN_ORIGIN, allowHttp = false, capabilities, trackDelivery = () => {} }: DatabaseGateway) {
  if (!isWebAdminOrigin(origin, allowHttp)) throw Error("Invalid WebAdmin origin for the selected transport");
  const secure = origin.startsWith("https://");
  const transport = secure ? {} : { transport: "http" };
  const cookieName = (name: string) => secure ? name : name.slice("__Host-".length) + "_http";
  const cookie = (name: string, value: string, age: number) => formatCookie(cookieName(name), value, age, secure);
  const clear = (name: string) => cookie(name, "", 0);
  const readSiteCookie = (req: IncomingMessage, name: string) => readCookie(req, cookieName(name));
  const initials = new Map<string, number>();
  const takeInitial = (req: IncomingMessage, supplied: unknown) => {
    const token = readSiteCookie(req, initialCookie);
    if ((initials.get(token) ?? 0) <= now() || !db.isCsrf("init", token, supplied)) return false;
    return initials.delete(token);
  };
  const reply = (res: ServerResponse, status: number, data: object, cookies: string[] = []) => {
    if (res.writableEnded || res.destroyed) return;
    res.writeHead(status, {
      "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex, nofollow",
      "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer", "Cross-Origin-Resource-Policy": "same-origin",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
      ...(status === 429 ? { "Retry-After": "60" } : {}),
      ...(cookies.length ? { "Set-Cookie": cookies } : {}),
    });
    res.end(JSON.stringify(data));
  };
  const client = (req: IncomingMessage, method: string) => {
    if (req.socket.remoteAddress !== "127.0.0.1" || req.headers.host !== internalHost ||
        (req.headers.origin !== undefined && req.headers.origin !== origin) ||
        (method === "POST" && req.headers.origin !== origin) ||
        (req.headers["sec-fetch-site"] !== undefined &&
          !["same-origin", "none"].includes(String(req.headers["sec-fetch-site"]))) ||
        Object.keys(req.headers).some(name => name.startsWith("x-forwarded-") ||
          ["forwarded", "x-real-ip", "authorization", "x-dc24h-admin-grant",
           "x-dc24h-session", "x-dc24h-csrf", "x-dc24h-stage4-session-digest"].includes(name))) return null;
    const ip = req.headers["x-dc24h-stage4-ip"];
    return typeof ip === "string" && isIP(ip) ? ip : null;
  };
  const minutes = 60_000;
  const limited = (endpoint: string, ip: string, global: number, perIp: number,
    extra: [string, number, number][] = []) => db.allowed([
      [endpoint + ":all", global, minutes], [endpoint + ":ip:" + ip, perIp, minutes], ...extra,
    ]);
  const sessionOutput = (session: { token: string; identity: { role: string } }, idleSeconds: number) => ({
    schema: 1, authenticated: true, role: session.identity.role, csrf: db.csrf("session", session.token), expires_in: idleSeconds,
    ...(capabilities ? { capabilities } : {}),
  });
  const sessionExpired = (res: ServerResponse) => reply(res, 401, { error: "unauthorized" }, [clear(sessionCookie)]);
  const sessionRenewed = (res: ServerResponse, token: string, idleSeconds: number, data: object) =>
    reply(res, 200, data, [cookie(sessionCookie, token, idleSeconds)]);
  const renew = async (res: ServerResponse, active: { token: string; identity: Identity }, data: object,
    background = false) => {
    if (background) {
      const verified = await db.session(active.token);
      if (!verified || verified.identity.id !== active.identity.id ||
          verified.identity.revision !== active.identity.revision || verified.identity.role !== active.identity.role)
        return sessionExpired(res);
      return reply(res, 200, data);
    }
    const idleSeconds = await db.touch(active.token, active.identity);
    if (idleSeconds === null) return sessionExpired(res);
    return sessionRenewed(res, active.token, idleSeconds, data);
  };
  const deliver = async (ticket: string, email: string, code: string) => {
    const ok = await sendCode(email, code).catch(() => false);
    return db.delivery(ticket, ok);
  };
  const deliverReset = async (username: string) => {
    const attempt = await db.beginPasswordReset(username);
    if (!attempt) return;
    const link = new URL("/#password-reset=" + attempt.token, origin).href;
    const delivered = await sendResetLink(attempt.email, link).catch(() => false);
    await db.passwordResetDelivery(attempt.token, delivered);
  };

  return {
    backend, capabilities, clear, client, cookie, db, deliver, deliverReset, initials, limited,
    minutes, now, readSiteCookie, renew, reply, sessionExpired, sessionOutput, sessionRenewed,
    takeInitial, trackDelivery, transport,
  };
}

export type PublicDatabaseState = ReturnType<typeof createPublicDatabaseState>;
