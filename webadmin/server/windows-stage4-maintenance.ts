import { spawn } from "node:child_process";
import type { IncomingMessage } from "node:http";
import { MAXMINDDB_LENGTH_BYTES, MAXMINDDB_UPLOAD_BYTES, MAXMINDDB_UPLOAD_TIMEOUT } from "../src/lib/maxminddb.ts";
import { decodeJson } from "./private-api-json.ts";
import { invokePrivateProgram } from "./private-native-program.ts";
import { PublicUpstreamError } from "./public-backend.ts";
import type { PublicBackendTransport } from "./public-backend.ts";

const outputLimit = 64 * 1024;
const digestPattern = /^[0-9a-f]{64}$/;
const brokerUnavailable = () => new PublicUpstreamError(503, "not_ready_or_unavailable");

export const windowsMaintenanceOperations = new Set([
  "certificates.status", "certificates.set", "service.status", "service.start", "service.stop", "service.restart",
  "configuration.read", "configuration.validate", "configuration.write", "configuration.restore",
]);

function decodeResponse(output: Buffer) {
  try {
    const value = decodeJson(output);
    if (!value || typeof value !== "object" || !("status" in value) || !("body" in value) ||
        typeof value.status !== "number" || !Number.isInteger(value.status)) throw brokerUnavailable();
    if (value.status === 200) return value.body;
    if (value.status < 400 || value.status > 599) throw brokerUnavailable();
    const code = value.body && typeof value.body === "object" && "error" in value.body ? value.body.error : undefined;
    throw new PublicUpstreamError(value.status, typeof code === "string" && /^[a-z_]{1,48}$/.test(code) ? code : undefined);
  } catch (error) {
    if (error instanceof PublicUpstreamError) throw error;
    throw brokerUnavailable();
  } finally { output.fill(0); }
}

function upload(executable: string, tokenFile: string, head: Buffer, source: IncomingMessage) {
  return new Promise<Buffer>((resolve, reject) => {
    const child = spawn(executable, ["--request", tokenFile], {
      windowsHide: true, env: { SystemRoot: process.env.SystemRoot }, stdio: ["pipe", "pipe", "ignore"],
    });
    const parts: Buffer[] = [];
    let total = 0;
    let failed = false;
    const cancel = () => { failed = true; child.kill(); };
    const interrupted = () => { if (!source.complete) cancel(); };
    const timer = setTimeout(cancel, MAXMINDDB_UPLOAD_TIMEOUT);
    source.once("close", interrupted);
    child.on("error", cancel);
    // An early authenticated refusal can close stdin before the browser finishes sending.
    child.stdin.on("error", () => { source.unpipe(child.stdin); });
    child.stdout.on("data", (part: Buffer) => {
      total += part.length;
      if (total > outputLimit) { part.fill(0); cancel(); }
      else parts.push(part);
    });
    child.once("close", code => {
      clearTimeout(timer);
      source.off("close", interrupted);
      source.unpipe(child.stdin);
      head.fill(0);
      const output = !failed && code === 0 ? Buffer.concat(parts, total) : undefined;
      for (const part of parts) part.fill(0);
      if (output) resolve(output);
      else reject(brokerUnavailable());
    });
    child.stdin.write(head, () => { head.fill(0); });
    source.pipe(child.stdin);
  });
}

export type WindowsMaintenance = { executable: string; tokenFile: string };

export function windowsMaintenanceRequest(config: WindowsMaintenance,
  path: Parameters<PublicBackendTransport>[0], method: "GET" | "POST", body: string | IncomingMessage,
  digest?: string): Promise<unknown> | undefined {
  let fields: Record<string, string | number>;
  if (path === "/api/v1/stage4/hub/maxminddb") {
    if (!digest || !digestPattern.test(digest)) throw new PublicUpstreamError(400, "bad_request");
    if (method === "GET" && body === "") fields = { operation: "maxmind.status", session_digest: digest };
    else if (method === "POST" && typeof body !== "string") {
      const value = body.headers["content-length"];
      if (typeof value !== "string" || !/^[1-9][0-9]{0,8}$/.test(value))
        throw new PublicUpstreamError(400, "invalid_archives");
      const length = Number(value);
      if (length > MAXMINDDB_UPLOAD_BYTES) throw new PublicUpstreamError(413, "upload_too_large");
      if (length <= MAXMINDDB_LENGTH_BYTES) throw new PublicUpstreamError(400, "invalid_archives");
      fields = { operation: "maxmind.install", session_digest: digest, length };
    } else throw new PublicUpstreamError(400, "bad_request");
  } else {
    if (typeof body !== "string" || method !== "POST") return undefined;
    const values = new URLSearchParams(body);
    const operation = values.get("operation") ?? "";
    if (path === "/api/v1/stage4/admin" && windowsMaintenanceOperations.has(operation)) {
      fields = Object.fromEntries(values);
    } else if (path === "/api/v1/stage4/tls/renewal" && ["status", "enable", "disable", "check", "run"].includes(operation)) {
      fields = { operation: "renewal." + operation, session_digest: values.get("session_digest") ?? "" };
    } else if (path === "/api/v1/stage4/hub/maxminddb/automatic") {
      fields = { ...Object.fromEntries(values), operation: "maxmind.configure", session_digest: digest ?? "" };
    } else return undefined;
  }
  if (typeof fields.session_digest !== "string" || !digestPattern.test(fields.session_digest))
    throw new PublicUpstreamError(400, "bad_request");
  const head = Buffer.from(JSON.stringify(fields) + "\n", "utf8");
  if (head.length > 16 * 1024) { head.fill(0); throw new PublicUpstreamError(400, "bad_request"); }
  const response = typeof body !== "string"
    ? upload(config.executable, config.tokenFile, head, body)
    : invokePrivateProgram(config.executable, ["--request", config.tokenFile], head, 160_000, outputLimit);
  return response.catch(() => { throw brokerUnavailable(); }).then(decodeResponse);
}
