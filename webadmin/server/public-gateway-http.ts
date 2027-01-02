import { randomBytes, timingSafeEqual } from "node:crypto";
import type { IncomingMessage } from "node:http";

export const prefix = "/stage4/v1/";
export const internalHost = "127.0.0.1:4278";
export const initialCookie = "__Host-dc24h_stage4_email_init";
export const pendingCookie = "__Host-dc24h_stage4_email_pending";
export const sessionCookie = "__Host-dc24h_stage4_session";
export const ttl = { initial: 60_000, pending: 300_000, idle: 120_000, absolute: 600_000 };
export const routes = new Map<string, "GET" | "POST">([
  ["challenge", "GET"], ["login/send", "POST"], ["login/verify", "POST"],
  ["session", "GET"], ["summary", "GET"], ["logout", "POST"],
  ["sessions/revoke", "POST"],
]);

export const secret = () => randomBytes(32).toString("hex");
export const sameSecret = (actual: unknown, expected: string) =>
  typeof actual === "string" && /^[0-9a-f]{64}$/.test(actual) &&
  timingSafeEqual(Buffer.from(actual, "hex"), Buffer.from(expected, "hex"));
export const formatCookie = (name: string, value: string, age: number, secure: boolean) =>
  `${name}=${value}; Path=/; Max-Age=${age};${secure ? " Secure;" : ""} HttpOnly; SameSite=Strict`;
export const cookie = (name: string, value: string, age: number) => formatCookie(name, value, age, true);
export const clear = (name: string) => cookie(name, "", 0);
export const readCookie = (req: IncomingMessage, name: string): string => {
  const raw = req.headers.cookie;
  if (typeof raw !== "string" || raw.length > 2048) return "";
  const matching = raw.split(";").map(item => item.trim()).filter(item => item.startsWith(name + "="));
  return matching.length === 1 ? matching[0]!.slice(name.length + 1) : "";
};
export const exactFields = (object: Record<string, unknown>, names: string[]) =>
  Object.keys(object).sort().join(",") === names.sort().join(",");
export const validActor = (value: unknown): value is string =>
  typeof value === "string" && /^[1-9]\d{0,18}$/.test(value) && BigInt(value) <= 9223372036854775807n;

export async function body(req: IncomingMessage, maximum = 2048): Promise<Record<string, unknown>> {
  const length = req.headers["content-length"];
  if (req.headers["transfer-encoding"] || !/^[1-9]\d{0,3}$/.test(String(length)) ||
      Number(length) > maximum || req.headers["content-type"] !== "application/json") throw Error("bad_body");
  const chunks: Buffer[] = [];
  let bytes = 0;
  const deadline = setTimeout(() => req.destroy(), 10_000);
  deadline.unref();
  try {
    for await (const part of req) {
      const data = part as Buffer;
      chunks.push(data); bytes += data.length;
      if (bytes > maximum) throw Error("bad_body");
    }
    if (bytes !== Number(length)) throw Error("bad_body");
    const full = Buffer.concat(chunks);
    try {
      const parsed: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(full));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw Error("bad_body");
      return parsed as Record<string, unknown>;
    } finally { full.fill(0); }
  } finally {
    clearTimeout(deadline);
    for (const part of chunks) part.fill(0);
  }
}
