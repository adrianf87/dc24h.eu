import { execFile } from "node:child_process";
import {
  constants,
  openSync,
  fstatSync,
  readSync,
  closeSync,
  lstatSync,
  realpathSync,
} from "node:fs";
import { isAbsolute, dirname, relative, resolve } from "node:path";
import { request } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Plugin } from "vite";
import { MAX_STATUS_RESPONSE_BYTES, parseSnapshot, UnsupportedStatusContract } from "../src/lib/status.ts";
import { MAX_USERS_RESPONSE_BYTES, parseHubUsers } from "../src/lib/users.ts";
import { accountMiddleware } from "./account-api.ts";
import type { AccountNativeCall } from "./account-api.ts";
import { InvalidPrivateApiResponse, readPrivateApiJson } from "./private-api-json.ts";
import { MAX_WINDOWS_STATUS_BYTES, MAX_WINDOWS_USERS_BYTES, parseWindowsStatus, parseWindowsUsers } from "./windows-status.ts";

interface Credentials {
  socket: string;
  token: string;
}

interface WindowsBridge {
  executable: string;
  tokenFile: string;
}

const configurationError = () => new Error("Invalid local API adapter configuration");
const loopback = ["127.0.0.1", "::1", "::ffff:127.0.0.1"];
const previewBundle = /^\/assets\/[A-Za-z0-9_-][A-Za-z0-9_.-]*\.(?:css|js)$/;
const privateFileExtension = /\.(?:token|password|key|pem|p12|pfx|ini|conf|sql|log)(?:\.|$)/i;
const responseLimits = {
  "/admin-api/v1/health": 16 * 1024,
  "/admin-api/v1/status": MAX_STATUS_RESPONSE_BYTES,
  "/admin-api/v1/users": MAX_USERS_RESPONSE_BYTES,
};

function trustedDirectories(path: string, uid: bigint) {
  // A root-owned sticky directory such as /tmp protects entries owned by
  // either root or the adapter UID. Every component, including the private
  // runtime directory below, has to meet the owner and mode checks.
  for (let directory = path; ; directory = dirname(directory)) {
    const stat = lstatSync(directory, { bigint: true });
    const sticky = stat.uid === 0n && (stat.mode & 0o1000n) !== 0n;
    if (!stat.isDirectory() || (stat.uid !== 0n && stat.uid !== uid) ||
        ((stat.mode & 0o022n) !== 0n && !sticky)) {
      throw configurationError();
    }
    if (dirname(directory) === directory) return;
  }
}

function socketIdentity(socket: string) {
  const uid = process.geteuid?.();
  if (uid === undefined || !isAbsolute(socket) || resolve(socket) !== socket) {
    throw configurationError();
  }
  const owner = BigInt(uid);
  const directory = dirname(socket);
  trustedDirectories(directory, owner);
  const endpoint = lstatSync(socket, { bigint: true });
  const parent = lstatSync(directory, { bigint: true });
  if (!endpoint.isSocket() || endpoint.uid !== owner || endpoint.mode & 0o077n ||
      !parent.isDirectory() || parent.uid !== owner || parent.mode & 0o077n) {
    throw configurationError();
  }
  return [parent.dev, parent.ino, endpoint.dev, endpoint.ino, endpoint.ctimeNs].join(":");
}

export function credentials(env: NodeJS.ProcessEnv, webRoot?: string): Credentials | WindowsBridge | null {
  const socket = env.DC24H_API_SOCKET;
  const file = env.DC24H_API_TOKEN_FILE;
  if (process.platform === "win32" && env.DC24H_API_BRIDGE) {
    const executable = env.DC24H_API_BRIDGE;
    if (socket || !file || !isAbsolute(file) || !isAbsolute(executable) ||
        !/[\\/]dc24h\.exe$/i.test(executable)) throw configurationError();
    if (webRoot) {
      const location = relative(realpathSync(webRoot), realpathSync(file));
      if (location !== ".." && !location.startsWith("..\\") && !isAbsolute(location)) throw configurationError();
    }
    return { executable, tokenFile: file };
  }
  if (!socket && !file) return null;
  let fd: number | undefined;
  const buffer = Buffer.alloc(67);
  try {
    const uid = process.geteuid?.();
    if (uid === undefined || !socket || !file || !isAbsolute(file) || resolve(file) !== file) {
      throw configurationError();
    }
    if (webRoot) {
      trustedDirectories(dirname(file), BigInt(uid));
      const location = relative(realpathSync(webRoot), realpathSync(file));
      if (location !== ".." && !location.startsWith("../")) throw configurationError();
    }
    socketIdentity(socket);
    fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.uid !== uid || stat.nlink !== 1 ||
        stat.mode & 0o077 || stat.size < 64 || stat.size > 66) {
      throw configurationError();
    }
    let count = 0, read = 0;
    do {
      read = readSync(fd, buffer, count, buffer.length - count, null);
      count += read;
    } while (read && count < buffer.length);
    const bytes = buffer.subarray(0, count);
    const token = bytes.toString("ascii").replace(/\r?\n$/, "");
    if (count > 66 || !/^[0-9a-fA-F]{64}$/.test(token) || bytes.some(byte => byte > 127)) {
      throw configurationError();
    }
    return { socket, token };
  } catch {
    throw configurationError();
  } finally {
    buffer.fill(0);
    if (fd !== undefined) closeSync(fd);
  }
}

function reply(res: ServerResponse, code: number, body: unknown) {
  if (res.destroyed || res.writableEnded) return;
  res.writeHead(code, {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(JSON.stringify(body));
}

function adminRoute(url: string) {
  return url === "/admin-api/v1/admin/access" || url.startsWith("/admin-api/v1/accounts") ||
    url === "/admin-api/v1/admin" || url === "/admin-api/v1/management" ||
    url === "/admin-api/v1/management/authorize" ||
    url === "/admin-api/v1/management/configuration" ||
    url === "/admin-api/v1/management/configuration/write" ||
    url === "/admin-api/v1/management/configuration/restore" ||
    /^\/admin-api\/v1\/management\/hub\/(?:status|start|stop|restart)$/.test(url) ||
    url.startsWith("/admin-api/v1/bans") || url === "/admin-api/v1/audit";
}

export function middleware(source: Credentials | WindowsBridge | null, administration = false,
  options: { native?: AccountNativeCall; origin?: string } = {}) {
  const bridge = source && "executable" in source ? source : null;
  const config = source && "socket" in source ? source : null;
  if ((bridge && administration && !options.native) || (options.native && (!bridge || !administration || !options.origin)))
    throw configurationError();
  let active = 0;
  let pinned: string | undefined;
  try {
    if (config) pinned = socketIdentity(config.socket);
  } catch {
    throw configurationError();
  }
  const socketIsCurrent = () => {
    try {
      return !!config && socketIdentity(config.socket) === pinned;
    } catch {
      return false;
    }
  };
  const accounts = accountMiddleware(config, socketIsCurrent, options);
  return (req: IncomingMessage, res: ServerResponse, next: () => void) => {
    const path = req.url;
    if (!path?.startsWith("/admin-api")) {
      next();
      return;
    }
    const error = (code: number, message: string) => reply(res, code, { error: message });
    const host = req.headers.host ?? "";
    if (!loopback.includes(req.socket.remoteAddress ?? "") ||
        !/^(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?$/.test(host) ||
        (req.headers.origin && req.headers.origin !== (options.origin ?? "http://" + host)) ||
        (req.headers["sec-fetch-site"] &&
          !["same-origin", "none"].includes(String(req.headers["sec-fetch-site"])))) {
      error(403, "forbidden");
      return;
    }
    if (administration && adminRoute(path)) {
      accounts(req, res);
      return;
    }
    if (req.method !== "GET") {
      res.setHeader("Allow", "GET");
      error(405, "method_not_allowed");
      return;
    }
    if (path !== "/admin-api/v1/status" && path !== "/admin-api/v1/health" && path !== "/admin-api/v1/users") {
      error(404, "not_found");
      return;
    }
    if (req.headers["transfer-encoding"] ||
        (req.headers["content-length"] && req.headers["content-length"] !== "0")) {
      error(400, "bad_request");
      return;
    }
    if (bridge) {
      if (active >= 8) return error(429, "api_busy");
      // The C++ bridge owns NTFS checks and pipe authentication. The token
      // itself never enters the Node process or a command line.
      const users = path === "/admin-api/v1/users";
      active++;
      const child = execFile(bridge.executable, [users ? "--users" : "--status", bridge.tokenFile], {
        timeout: 3500, windowsHide: true, encoding: "buffer",
        maxBuffer: users ? MAX_WINDOWS_USERS_BYTES : MAX_WINDOWS_STATUS_BYTES,
      }, (reason, stdout) => {
        active--;
        try {
          if (reason) return error(502, "api_unavailable");
          if (users) return reply(res, 200, parseWindowsUsers(stdout));
          const snapshot = parseWindowsStatus(stdout);
          reply(res, 200, path === "/admin-api/v1/status" ? snapshot : { status: "ok" });
        } catch (reason) {
          error(502, reason instanceof UnsupportedStatusContract ? "incompatible_api_version" : "invalid_api_response");
        } finally {
          stdout.fill(0);
        }
      });
      res.once("close", () => { if (!res.writableEnded) child.kill(); });
      return;
    }
    if (!config) {
      error(503, "api_unconfigured");
      return;
    }
    if (active >= 8) {
      error(429, "api_busy");
      return;
    }
    if (!socketIsCurrent()) {
      error(502, "api_unavailable");
      return;
    }

    // The local UID and private runtime directory remain trusted. Rechecking
    // a pathname narrows the replacement window but does not authenticate a peer.
    const upstream = request({
      socketPath: config.socket,
      path: path.replace("/admin-api/", "/api/"),
      method: "GET",
      agent: false,
      headers: {
        Host: "localhost",
        Authorization: "Bearer " + config.token,
        Accept: "application/json",
        Connection: "close",
      },
    });
    active++;
    let done = false;
    const finish = () => {
      if (done) return false;
      done = true;
      active--;
      clearTimeout(timer);
      return true;
    };
    const fail = (code: number, message: string) => {
      if (finish()) error(code, message);
      upstream.destroy();
    };
    const timer = setTimeout(() => fail(504, "api_timeout"), 2_000);
    res.once("close", () => {
      finish();
      upstream.destroy();
    });
    upstream.on("response", async response => {
      if (done) { response.destroy(); return; }
      if (response.statusCode === 429) return fail(429, "api_busy");
      if (response.statusCode === 401) return fail(502, "api_unauthorized");
      if (response.statusCode !== 200) return fail(502, "api_unavailable");
      let data: unknown;
      try { data = await readPrivateApiJson(response, responseLimits[path]); }
      catch (reason) {
        fail(502, reason instanceof InvalidPrivateApiResponse ? "invalid_api_response" : "api_unavailable");
        return;
      }
      if (!finish()) return;
      try {
        if (path === "/admin-api/v1/status") reply(res, 200, parseSnapshot(data, Date.now()));
        else if (path === "/admin-api/v1/users") {
          const { schema, truncated, users } = parseHubUsers(data);
          reply(res, 200, { schema, truncated, users });
        } else if (data && typeof data === "object" && "status" in data && data.status === "ok") {
          reply(res, 200, { status: "ok" });
        } else {
          throw new Error("Invalid health response");
        }
      } catch (reason) {
        error(502, reason instanceof UnsupportedStatusContract ? "incompatible_api_version" : "invalid_api_response");
      }
    });
    upstream.on("error", () => fail(502, "api_unavailable"));
    upstream.end();
  };
}

export function localApiPlugin(): Plugin {
  const administration = process.env.DC24H_DEV_ADMIN === "1";
  return {
    name: "dc24h-local-development-api",
    configureServer(server) {
      const config = credentials(process.env, server.config.root);
      const host = server.config.server.host;
      if (config && (typeof host !== "string" || !["127.0.0.1", "::1", "localhost"].includes(host))) {
        throw configurationError();
      }
      if (config) {
        server.config.logger.warn("WebAdmin uses a trusted local machine. Other local users can reach the loopback adapter.");
      }
      server.middlewares.use(middleware(config, administration));
    },
    transformIndexHtml(html, context) {
      const mode = process.platform === "win32" && process.env.DC24H_API_BRIDGE ? "windows-read-only" : "read-only";
      return context.server && !administration
        ? html.replace('data-webadmin-mode="local-admin"', `data-webadmin-mode="${mode}"`)
        : html;
    },
    configurePreviewServer(server) {
      server.middlewares.use((req, res, next) => {
        const path = req.url?.split("?", 1)[0] ?? "";
        if (path === "/" || path === "/index.html") {
          req.url = "/preview.html";
        } else if (path !== "/preview.html" && path !== "/favicon.svg" &&
            (!previewBundle.test(path) || privateFileExtension.test(path))) {
          reply(res, 403, { error: "static_preview" });
          return;
        }
        next();
      });
    },
  };
}
