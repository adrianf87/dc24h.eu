import { win32 } from "node:path";
import { isJsonContentType } from "../src/lib/json-content-type.ts";
import { parseSnapshot } from "../src/lib/status.ts";
import { decodeJson, InvalidPrivateApiResponse, PublicUpstreamError } from "./private-api-json.ts";
import { invokePrivateProgram } from "./private-native-program.ts";
import { windowsMaintenanceRequest } from "./windows-stage4-maintenance.ts";
import type { WindowsMaintenance } from "./windows-stage4-maintenance.ts";
import type { PublicBackendGrant, PublicBackendTransport } from "./public-backend.ts";

const MAX_FORM_BYTES = 7000;
const MAX_REQUEST_BYTES = 8192;
const MAX_STAGE4_ADMIN_FORM_BYTES = 12 * 1024;
const MAX_STAGE4_ADMIN_REQUEST_BYTES = 16 * 1024;
const stage4AdminPath = "/api/v1/stage4/admin";
const MAX_RESPONSE_HEADERS = 1024;
const MAX_RESPONSE_BODY = 65_536;
const virtualServiceSid = /^S-1-5-80-(?:\d{1,10}-){4}\d{1,10}$/;
const accountMethods = new Map<string, "GET" | "POST">([
  ["/api/v1/status", "GET"], ["/api/v1/stage4/identity-summary", "GET"],
  ["/api/v1/admin/access", "POST"], [stage4AdminPath, "POST"],
]);
const liveHubPaths = new Set([
  "/api/v1/stage4/hub/name", "/api/v1/stage4/hub/profile", "/api/v1/stage4/hub/language",
  "/api/v1/stage4/hub/welcome", "/api/v1/stage4/hub/messages",
  "/api/v1/stage4/hub/share-limits", "/api/v1/stage4/hub/user-limits", "/api/v1/stage4/hub/kick",
  "/api/v1/stage4/hublist", "/api/v1/stage4/hublist/status", "/api/v1/stage4/hublist/entry", "/api/v1/stage4/hublist/limit",
]);

export function isWindowsServiceSid(value: unknown): value is string {
  return typeof value === "string" && virtualServiceSid.test(value);
}

export function isWindowsNativePath(path: unknown): path is string {
  return typeof path === "string" && /^[A-Za-z]:\\[^\\]/.test(path) && win32.normalize(path) === path &&
    !/[:"<>|?*\x00-\x1f]/.test(path.slice(2)) && !/(?:[. ](?:\\|$)|\\$)/.test(path);
}

export function encodeWindowsStage4Request(path: string, method: "GET" | "POST", body: string,
  grant?: PublicBackendGrant): Buffer {
  const allowedMethod = liveHubPaths.has(path) ? "POST" : accountMethods.get(path);
  if (allowedMethod !== method || grant) throw new PublicUpstreamError(501, "not_implemented");
  const formLimit = path === stage4AdminPath ? MAX_STAGE4_ADMIN_FORM_BYTES : MAX_FORM_BYTES;
  const requestLimit = path === stage4AdminPath ? MAX_STAGE4_ADMIN_REQUEST_BYTES : MAX_REQUEST_BYTES;
  if (method === "GET" ? body !== "" : !body || body.length > formLimit || /[^\x20-\x7e]/.test(body))
    throw new PublicUpstreamError(400, "bad_request");
  const headers = ["Host: localhost", "Accept: application/json", "Connection: close"];
  if (method === "POST") headers.push("Content-Type: application/x-www-form-urlencoded", "Content-Length: " + body.length);
  const wire = `${method} ${path} HTTP/1.1\r\n${headers.join("\r\n")}\r\n\r\n${body}`;
  if (wire.length > requestLimit) throw new PublicUpstreamError(400, "bad_request");
  return Buffer.from(wire, "ascii");
}

export function parseWindowsStage4Response(wire: Buffer): unknown {
  const boundary = wire.indexOf("\r\n\r\n");
  if (boundary < 0 || boundary + 4 > MAX_RESPONSE_HEADERS) throw new InvalidPrivateApiResponse();
  const header = wire.toString("latin1", 0, boundary);
  const [first, ...fields] = header.split("\r\n");
  const status = /^HTTP\/1\.1 ([2-5][0-9]{2}) [A-Za-z][A-Za-z ]{0,63}$/.exec(first);
  if (!status) throw new InvalidPrivateApiResponse();
  const headers = new Map<string, string>();
  for (const field of fields) {
    const parsed = /^([a-zA-Z0-9-]+): ([\x20-\x7e]+)$/.exec(field);
    if (!parsed) throw new InvalidPrivateApiResponse();
    const key = parsed[1].toLowerCase();
    if (headers.has(key) || key === "transfer-encoding") throw new InvalidPrivateApiResponse();
    headers.set(key, parsed[2]);
  }
  const size = headers.get("content-length");
  const body = wire.subarray(boundary + 4);
  if (headers.get("connection") !== "close" || !isJsonContentType(headers.get("content-type")) || !size ||
      !/^(?:0|[1-9][0-9]{0,4})$/.test(size) || Number(size) !== body.length || body.length > MAX_RESPONSE_BODY)
    throw new InvalidPrivateApiResponse();
  let data: unknown;
  try { data = decodeJson(body); } catch { throw new InvalidPrivateApiResponse(); }
  if (status[1] === "200") return data;
  const error = data && typeof data === "object" && "error" in data ? data.error : undefined;
  throw new PublicUpstreamError(Number(status[1]), typeof error === "string" && /^[a-z_]{1,48}$/.test(error) ? error : undefined);
}

export function windowsStage4Transport(config: {
  executable: string; tokenFile: string; authoritySid?: string;
  maintenance?: WindowsMaintenance;
  hub?: { executable: string; tokenFile: string };
  liveHubControl?: boolean;
}): PublicBackendTransport {
  if (!isWindowsNativePath(config.executable) || win32.basename(config.executable).toLowerCase() !== "dc24h-account-admin.exe" ||
      !isWindowsNativePath(config.tokenFile) || (config.authoritySid !== undefined && !isWindowsServiceSid(config.authoritySid)) ||
      (config.maintenance && (!isWindowsNativePath(config.maintenance.tokenFile) || !isWindowsNativePath(config.maintenance.executable) ||
        win32.basename(config.maintenance.executable).toLowerCase() !== "dc24h-maintenance.exe")) ||
      (config.hub && (!isWindowsNativePath(config.hub.tokenFile) || !isWindowsNativePath(config.hub.executable) ||
        win32.basename(config.hub.executable).toLowerCase() !== "dc24h.exe")))
    throw Error("Invalid Windows Stage IV account bridge configuration");
  const args = ["--request", config.tokenFile];
  if (config.authoritySid) args.push("--authority-sid", config.authoritySid);
  const accountCall = async (path: string, method: "GET" | "POST", body: string, grant?: PublicBackendGrant) => {
    const wire = encodeWindowsStage4Request(path, method, body, grant);
    const response = await invokePrivateProgram(config.executable, args, wire, liveHubPaths.has(path) ? 24_000 : 18_000,
      MAX_RESPONSE_HEADERS + MAX_RESPONSE_BODY);
    try { return parseWindowsStage4Response(response); } finally { response.fill(0); }
  };
  const hubCall = async (hub: NonNullable<typeof config.hub>, operation: string) => {
    const output = await invokePrivateProgram(hub.executable, ["--gateway-read", operation, hub.tokenFile],
      Buffer.alloc(0), 4000, MAX_RESPONSE_BODY).catch(() => {
      throw new PublicUpstreamError(503, "not_ready_or_unavailable");
    });
    try { return decodeJson(output); } finally { output.fill(0); }
  };
  let active = 0;
  return async (path, method, body = "", grant, sessionDigest) => {
    if (active >= 8) throw new PublicUpstreamError(429, "rate_limited");
    active++;
    try {
      if (config.maintenance && !grant) {
        const request = windowsMaintenanceRequest(config.maintenance, path, method, body, sessionDigest);
        if (request) return await request;
      }
      if (typeof body !== "string" || (liveHubPaths.has(path) && !config.liveHubControl))
        throw new PublicUpstreamError(501, "not_implemented");
      if (sessionDigest !== undefined) {
        if (!config.hub || path !== "/api/v1/stage4/hub/maxminddb" || method !== "GET" || body || grant ||
            !/^[0-9a-f]{64}$/.test(sessionDigest)) throw new PublicUpstreamError(501, "not_implemented");
        const form = new URLSearchParams({ operation: "maxminddb.status", session_digest: sessionDigest }).toString();
        const access = await accountCall("/api/v1/stage4/admin", "POST", form);
        if (!access || typeof access !== "object" || !("authorized" in access) || access.authorized !== true)
          throw new PublicUpstreamError(403, "forbidden");
        return await hubCall(config.hub, "maxmind");
      }
      const read = /^\/api\/v1\/stage4\/hub\/(health|ready|status|users)$/.exec(path)?.[1];
      if (config.hub && read && method === "GET" && !body && !grant) {
        const value = await hubCall(config.hub, read === "health" ? "status" : read);
        if (read === "health") {
          parseSnapshot(value);
          return { status: "ok" };
        }
        return value;
      }
      return await accountCall(path, method, body, grant);
    } finally { active--; }
  };
}
