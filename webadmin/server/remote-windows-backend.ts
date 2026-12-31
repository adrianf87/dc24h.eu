import { win32 } from "node:path";
import { decodeJson, PublicUpstreamError } from "./private-api-json.ts";
import { invokePrivateProgram } from "./private-native-program.ts";
import type { RemoteTransport, RemoteUpstreamGrant } from "./remote-gateway.ts";
import { isWindowsNativePath, isWindowsServiceSid, parseWindowsStage4Response } from "./windows-stage4-transport.ts";

const unavailable = () => Object.assign(new Error("unavailable"), { status: 503 });
const maxNativeResponse = 65_536;

export function encodeRemoteWindowsRequest(path: "/api/v1/admin/access" | "/api/v1/management" | "/api/v1/status",
  method: "GET" | "POST", body = "", grant?: RemoteUpstreamGrant): Buffer {
  const headers = ["Host: localhost", "Accept: application/json", "Connection: close"];
  if (path === "/api/v1/admin/access" && method === "POST" && !grant && body.length <= 7000 &&
      /^actor_id=[1-9][0-9]{0,18}&proof=(?:[A-Za-z0-9.!~*'()_\-]|%[0-9A-F]{2})+$/.test(body)) {
    headers.push("Content-Type: application/x-www-form-urlencoded", "Content-Length: " + body.length);
  } else if (path === "/api/v1/management" && method === "GET" && !body && grant &&
      /^[0-9a-f]{64}$/.test(grant.grant) && /^[0-9a-f]{32}$/.test(grant.apiSession) && /^[0-9a-f]{64}$/.test(grant.apiCsrf)) {
    headers.push("X-DC24H-Admin-Grant: " + grant.grant, "X-DC24H-Session: " + grant.apiSession,
      "X-DC24H-Csrf: " + grant.apiCsrf);
  } else if (path !== "/api/v1/status" || method !== "GET" || body || grant) throw unavailable();
  return Buffer.from(`${method} ${path} HTTP/1.1\r\n${headers.join("\r\n")}\r\n\r\n${body}`, "ascii");
}

export function remoteWindowsBackend(bin: string, config: {
  accountTokenFile: string; accountAuthoritySid: string; hubTokenFile: string;
}): { call: RemoteTransport; ready(): Promise<void> } {
  if (!isWindowsNativePath(bin) || !isWindowsNativePath(config.accountTokenFile) ||
      !isWindowsNativePath(config.hubTokenFile) || !isWindowsServiceSid(config.accountAuthoritySid)) throw unavailable();
  const account = async (input: Buffer) => {
    let result: Buffer | undefined;
    try {
      result = await invokePrivateProgram(win32.join(bin, "dc24h-account-admin.exe"),
        ["--remote-request", config.accountTokenFile, "--authority-sid", config.accountAuthoritySid],
        input, 4000, maxNativeResponse + 1024);
      return parseWindowsStage4Response(result);
    } catch (error) {
      if (error instanceof PublicUpstreamError) throw error;
      throw unavailable();
    } finally { result?.fill(0); }
  };
  const hub = async (selector: "status" | "ready") => {
    const result = await invokePrivateProgram(win32.join(bin, "dc24h.exe"),
      ["--remote-read", selector, config.hubTokenFile], Buffer.alloc(0), 4000, maxNativeResponse);
    try { return decodeJson(result); }
    finally { result.fill(0); }
  };
  let active = 0;
  const call: RemoteTransport = async (path, method, body, grant) => {
    if (active >= 8) throw Object.assign(new Error("upstream_busy"), { status: 429 });
    const wire = encodeRemoteWindowsRequest(path, method, body, grant);
    active++;
    try { return await (path === "/api/v1/status" ? hub("status") : account(wire)); }
    finally { active--; wire.fill(0); }
  };
  return {
    call,
    async ready() {
      await account(encodeRemoteWindowsRequest("/api/v1/status", "GET"));
      const state = await hub("ready");
      if (!state || typeof state !== "object" || !("status" in state) || state.status !== "ready") throw unavailable();
    },
  };
}
