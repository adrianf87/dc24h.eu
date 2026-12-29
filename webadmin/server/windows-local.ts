import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import type { RequestListener } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { extname, join, resolve } from "node:path";
import { TLSSocket } from "node:tls";
import { credentials, middleware } from "./local-api.ts";
import { windowsLocalAdministration } from "./windows-local-accounts.ts";
import { WEBADMIN_VERSION } from "../src/lib/status.ts";

// The installed read-only panel is independent of the opt-in TLS and local
// account authority. Neither mode mounts a Vite development server.
const root = join(import.meta.dirname, "dist");
const bin = resolve(import.meta.dirname, "../bin");
const config = credentials({
  DC24H_API_BRIDGE: join(bin, "dc24h.exe"),
  DC24H_API_TOKEN_FILE: process.env.DC24H_API_TOKEN_FILE ??
    join(process.env.ProgramData ?? "C:\\ProgramData", "dc24h", "api.token"),
}, root);
if (!config) throw new Error("Missing Windows status bridge");
const administration = process.env.DC24H_LOCAL_ADMIN_CONFIG === undefined ? undefined :
  await windowsLocalAdministration(bin, process.env.DC24H_LOCAL_ADMIN_CONFIG);
const api = middleware(config, !!administration, administration);
const manifest = JSON.parse(readFileSync(join(root, ".dc24h-build.json"), "utf8"));
if (manifest.schema !== 1 || manifest.version !== WEBADMIN_VERSION) throw new Error("WebAdmin version mismatch");
const assets = new Map<string, Buffer>();
for (const [key, sha256] of Object.entries(manifest.files)) {
  if (!/^(?:index\.html|favicon\.svg|assets\/[A-Za-z0-9._-]+\.(?:js|css|woff2|svg))$/.test(key)) continue;
  const data = readFileSync(join(root, key));
  if (createHash("sha256").update(data).digest("hex") !== sha256) throw new Error("WebAdmin checksum mismatch");
  if (key === "index.html") {
    const html = data.toString("utf8");
    if (!html.includes('data-webadmin-mode="local-admin"')) throw new Error("Missing WebAdmin mode marker");
    const panel = administration ? html : html.replace('data-webadmin-mode="local-admin"', 'data-webadmin-mode="windows-read-only"');
    assets.set("/index.html", Buffer.from(panel));
  } else {
    assets.set("/" + key, data);
  }
}
if (!assets.has("/index.html")) throw new Error("Missing WebAdmin index");
const types = new Map([[".js", "text/javascript"], [".css", "text/css"], [".html", "text/html"],
  [".svg", "image/svg+xml"], [".woff2", "font/woff2"]]);
const handle: RequestListener = (req, res) => {
  const host = administration ? "localhost:5173" : "127.0.0.1:5173";
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'");
  if (req.headers.host !== host || req.socket.remoteAddress !== "127.0.0.1" ||
      (administration && (!(req.socket instanceof TLSSocket) || req.socket.servername !== "localhost"))) {
    res.writeHead(403).end();
    return;
  }
  api(req, res, () => {
    const path = req.url === "/" ? "/index.html" : req.url ?? "";
    const data = assets.get(path);
    if (!data || req.method !== "GET") { res.writeHead(404).end(); return; }
    res.writeHead(200, {
      "Content-Type": types.get(extname(path)) ?? "application/octet-stream",
    }).end(data);
  });
};
const app = administration ? createHttpsServer({ ...administration.tls, handshakeTimeout: 5000 }, handle) : createServer(handle);
app.headersTimeout = 6000;
app.requestTimeout = 10_000;
app.maxRequestsPerSocket = 50;
app.maxConnections = 32;
app.listen(5173, "127.0.0.1", () => console.log("WebAdmin " + (administration?.origin ?? "http://127.0.0.1:5173") + "/"));
