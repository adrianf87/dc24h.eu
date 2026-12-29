import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, resolve } from "node:path";
import { credentials, middleware } from "./local-api.ts";
import { WEBADMIN_VERSION } from "../src/lib/status.ts";

// Installed alongside dist/, with no Vite development server or write routes.
const root = join(import.meta.dirname, "dist");
const config = credentials({
  DC24H_API_BRIDGE: resolve(import.meta.dirname, "../bin/dc24h.exe"),
  DC24H_API_TOKEN_FILE: process.env.DC24H_API_TOKEN_FILE ??
    join(process.env.ProgramData ?? "C:\\ProgramData", "dc24h", "api.token"),
}, root);
if (!config) throw new Error("Missing Windows status bridge");
const api = middleware(config);
const manifest = JSON.parse(readFileSync(join(root, ".dc24h-build.json"), "utf8"));
if (manifest.schema !== 1 || manifest.version !== WEBADMIN_VERSION) throw new Error("WebAdmin version mismatch");
const assets = new Map<string, Buffer>();
for (const [key, sha256] of Object.entries(manifest.files)) {
  if (!/^(?:index\.html|favicon\.svg|assets\/[A-Za-z0-9._-]+\.(?:js|css|woff2|svg))$/.test(key)) continue;
  const data = readFileSync(join(root, key));
  if (createHash("sha256").update(data).digest("hex") !== sha256) throw new Error("WebAdmin checksum mismatch");
  if (key === "index.html") {
    const html = data.toString("utf8");
    const panel = html.replace('data-webadmin-mode="local-admin"', 'data-webadmin-mode="windows-read-only"');
    if (panel === html) throw new Error("Missing WebAdmin mode marker");
    assets.set("/index.html", Buffer.from(panel));
  } else {
    assets.set("/" + key, data);
  }
}
if (!assets.has("/index.html")) throw new Error("Missing WebAdmin index");
const types = new Map([[".js", "text/javascript"], [".css", "text/css"], [".html", "text/html"],
  [".svg", "image/svg+xml"], [".woff2", "font/woff2"]]);
createServer((req, res) => {
  if (req.headers.host !== "127.0.0.1:5173") { res.writeHead(403).end(); return; }
  api(req, res, () => {
    const path = req.url === "/" ? "/index.html" : req.url ?? "";
    const data = assets.get(path);
    if (!data || req.method !== "GET") { res.writeHead(404).end(); return; }
    res.writeHead(200, {
      "Content-Type": types.get(extname(path)) ?? "application/octet-stream",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
    }).end(data);
  });
}).listen(5173, "127.0.0.1", () => console.log("WebAdmin http://127.0.0.1:5173/"));
