import { timingSafeEqual } from "node:crypto";
import { request } from "node:http";
import type { IncomingMessage } from "node:http";
import { performance } from "node:perf_hooks";
import { readPrivateApiJson } from "./private-api-json.ts";
import { type Credentials, type RemoteUpstreamGrant, type Session, type UpstreamPath } from "./remote-gateway-types.ts";

const cookiePath = "/remote/v1";
export const maxSessions = 4;
const idleTime = 2 * 60_000;
export const absoluteTime = 10 * 60_000;
export const remainingLifetime = (session: Session, at: number) =>
  Math.min(session.created + absoluteTime, session.used + idleTime) - at;
export const challengeTime = 2 * 60_000;
export const maxBody = 2048;
export const maxCeremonyBody = 32768;
const upstreamTimeout = 4000;
const maxUpstreamBody = 65536;
export const object = (data: unknown): Record<string, unknown> => {
  if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error("Invalid response");
  return data as Record<string, unknown>;
};
export const sameSecret = (a: string, b: string): boolean =>
  /^[0-9a-f]{64}$/.test(a) && /^[0-9a-f]{64}$/.test(b) &&
  timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
export const loopback = (peer: string | undefined): boolean =>
  peer === "127.0.0.1" || peer === "::1" || peer === "::ffff:127.0.0.1";
export const untrustedProxyHeader = (req: IncomingMessage): boolean =>
  Object.keys(req.headers).some((name) =>
    name === "authorization" || name === "proxy" || name === "proxy-authorization" ||
    name === "forwarded" || name === "x-real-ip" || name === "x-original-url" ||
    name === "x-rewrite-url" || name.startsWith("x-forwarded-"));
export const cookie = (req: IncomingMessage, key: string): string => {
  const raw = req.headers.cookie;
  if (typeof raw !== "string" || raw.length > 1024) return "";
  const found = raw.split(";").map((part) => part.trim()).filter((part) => part.startsWith(key + "="));
  if (found.length !== 1) return "";
  return found[0]!.slice(key.length + 1);
};
export const setCookie = (key: string, value: string, age: number): string =>
  key + "=" + value + "; Path=" + cookiePath + "; HttpOnly; Secure; SameSite=Strict; Max-Age=" + age;
export const upstreamUnavailable = () => Object.assign(new Error("upstream_unavailable"), { status: 503 });

// Fixed upstream paths: a grant never becomes a general-purpose HTTP proxy.
export async function upstream(config: Credentials, path: UpstreamPath,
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
