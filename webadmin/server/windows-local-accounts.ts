import { X509Certificate } from "node:crypto";
import { win32 } from "node:path";
import type { AccountNativeCall } from "./account-api.ts";
import { decodeJson, InvalidPrivateApiResponse } from "./private-api-json.ts";
import { invokePrivateProgram } from "./private-native-program.ts";
import { PublicUpstreamError } from "./public-backend.ts";
import { isWindowsNativePath, parseWindowsStage4Response } from "./windows-stage4-transport.ts";

const localOrigin = "https://localhost:5173";
const responseBytes = 16_384;
const headerBytes = 1024;
const formBytes = 7000;
const unavailable = () => Error("Windows Local WebAdmin administration unavailable");

export function encodeWindowsLocalRequest({ path, method, body, access }: Omit<Parameters<AccountNativeCall>[0], "signal" | "timeout">): Buffer {
  if (!/^\/api\/v1\/[a-z_0-9?=\-\/&]{1,160}$/.test(path) || (method !== "GET" && method !== "POST") ||
      (method === "POST" ? !body?.length || body.length > formBytes : !!body?.length)) throw unavailable();
  const headers = ["Host: localhost", "Accept: application/json", "Connection: close"];
  if (access) {
    if (!/^[0-9a-f]{64}$/.test(access.grant) || !/^[0-9a-f]{32}$/.test(access.session) || !/^[0-9a-f]{64}$/.test(access.csrf))
      throw unavailable();
    headers.push("X-DC24H-Admin-Grant: " + access.grant, "X-DC24H-Session: " + access.session, "X-DC24H-Csrf: " + access.csrf);
  }
  if (body && method === "POST") headers.push("Content-Type: application/x-www-form-urlencoded", "Content-Length: " + body.length);
  const head = Buffer.from(`${method} ${path} HTTP/1.1\r\n${headers.join("\r\n")}\r\n\r\n`, "ascii");
  if (head.length + (body?.length ?? 0) > 8192) { head.fill(0); throw unavailable(); }
  if (!body) return head;
  const request = Buffer.concat([head, body]);
  head.fill(0);
  return request;
}

export async function windowsLocalAdministration(bin: string, runtimeFile: string) {
  if (!isWindowsNativePath(bin) || !isWindowsNativePath(runtimeFile)) throw unavailable();
  const executable = win32.join(bin, "dc24h-account-admin.exe");
  const bytes = await invokePrivateProgram(executable, ["--read-gateway-config", runtimeFile], Buffer.alloc(0), 4000, 65_536);
  let settings: unknown;
  try { settings = decodeJson(bytes); }
  finally { bytes.fill(0); }
  if (!settings || typeof settings !== "object" || Array.isArray(settings)) throw unavailable();
  const { tokenFile, tls } = settings as { tokenFile?: unknown; tls?: { certificate?: unknown; key?: unknown } };
  if (!isWindowsNativePath(tokenFile) || typeof tls?.certificate !== "string" || typeof tls.key !== "string" ||
      !tls.certificate.startsWith("-----BEGIN CERTIFICATE-----") ||
      !/^-----BEGIN (?:EC |RSA )?PRIVATE KEY-----/.test(tls.key)) throw unavailable();
  const certificate = new X509Certificate(tls.certificate);
  const at = Date.now();
  if (certificate.checkHost("localhost", { subject: "never", wildcards: false }) !== "localhost" ||
      at < Date.parse(certificate.validFrom) || at >= Date.parse(certificate.validTo)) throw unavailable();

  const native: AccountNativeCall = async request => {
    const body = encodeWindowsLocalRequest(request);
    const response = await invokePrivateProgram(executable, ["--local-request", tokenFile], body,
      request.timeout, responseBytes + headerBytes, request.signal);
    try {
      const end = response.indexOf("\r\n\r\n");
      if (end < 0 || response.length - end - 4 > responseBytes) throw new InvalidPrivateApiResponse();
      return { status: 200, data: parseWindowsStage4Response(response) };
    } catch (error) {
      if (error instanceof PublicUpstreamError) return { status: error.status, data: { error: error.code } };
      throw error;
    } finally { response.fill(0); }
  };
  const check = await native({ path: "/api/v1/status", method: "GET", timeout: 4000, signal: AbortSignal.timeout(4000) });
  if (check.status !== 200 || !check.data || typeof check.data !== "object" || !("status" in check.data) || check.data.status !== "ok")
    throw unavailable();
  return { origin: localOrigin, tls: { cert: tls.certificate, key: tls.key, minVersion: "TLSv1.2" as const }, native };
}
