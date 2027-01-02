import { randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { type Credentials, type RemoteOptions, type RemoteTransport } from "./remote-gateway-types.ts";
import { createRemoteGatewayState } from "./remote-gateway-state.ts";
import { loopback, untrustedProxyHeader } from "./remote-gateway-http.ts";
import { handleRemoteLogin } from "./remote-gateway-login.ts";
import { handleRemotePasskeys } from "./remote-gateway-passkeys.ts";
import { handleRemoteSession } from "./remote-gateway-session.ts";
export { type RemoteUpstreamGrant, type RemoteTransport, type RemoteOptions } from "./remote-gateway-types.ts";

export { isJsonContentType } from "../src/lib/json-content-type.ts";
export type { RemoteEvent } from "./remote-audit.ts";

const prefix = "/remote/v1/";
const passkeyPost = new Set(["passkey/login/options", "passkey/login/finish", "passkey/enroll/options",
  "passkey/enroll/finish", "passkey/device/rename", "passkey/device/revoke"]);
const safePath = new Set(["challenge", "login", "session", "summary", "logout", "passkey/devices", ...passkeyPost]);

export function remoteGateway(config: Credentials | RemoteTransport | null, options: RemoteOptions) {
  const state = createRemoteGatewayState(config, options);
  const {
    auditReady, clock, log, prune, rateLimiterReady, reply, requestIds,
  } = state;
  return async (req: IncomingMessage, res: ServerResponse) => {
    // Fresh for every HTTP attempt, even rejected methods and paths. Do not
    // derive this value from Host, Origin, actor ID or a forwarded header.
    requestIds.set(res, randomBytes(16).toString("hex"));
    const path = req.url ?? "";
    const method = req.method ?? "";
    const now = clock();
    prune(now);
    const name = path.startsWith(prefix) ? path.slice(prefix.length) : "";
    const post = name === "login" || name === "logout" || passkeyPost.has(name);
    const valid = safePath.has(name) && (post ? method === "POST" : method === "GET");
    // No query strings, normalized paths, wildcard methods or forwarding.
    if (!valid) { log("route_refused"); reply(res, 404, { error: "not_found" }); return; }
    const host = req.headers.host ?? "";
    if (!loopback(req.socket.remoteAddress) ||
      !/^(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?$/.test(host) ||
      (req.headers.origin && req.headers.origin !== options.origin) ||
      (req.headers["sec-fetch-site"] && !["same-origin", "none"].includes(String(req.headers["sec-fetch-site"]))) ||
      req.headers["x-dc24h-admin-grant"] || req.headers["x-dc24h-session"] ||
      req.headers["x-dc24h-csrf"] || untrustedProxyHeader(req) ||
      (post && req.headers.origin !== options.origin)) {
      log("route_refused"); reply(res, 403, { error: "forbidden" }); return;
    }
    if (!post && (req.headers["transfer-encoding"] ||
      (req.headers["content-length"] && req.headers["content-length"] !== "0"))) {
      reply(res, 400, { error: "bad_request" }); return;
    }
    if (!auditReady() || !rateLimiterReady()) {
      reply(res, 503, { error: "unavailable" }); return;
    }
    if (name === "challenge" || name === "login") return handleRemoteLogin(state, req, res, name, now);
    if (name.startsWith("passkey/")) return handleRemotePasskeys(state, req, res, name, now);
    return handleRemoteSession(state, req, res, name, now);
  };
}
