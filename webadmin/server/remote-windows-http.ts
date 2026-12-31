import { createHash, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import type { RequestListener } from "node:http";
import { extname, join } from "node:path";
import { TLSSocket } from "node:tls";
import { WEBADMIN_VERSION } from "../src/lib/status.ts";

const assetPath = /^assets\/[A-Za-z0-9._-]+\.(?:js|css|woff2|svg|png)$/;
const cipherSuites = [
  "TLS_AES_256_GCM_SHA384",
  "TLS_CHACHA20_POLY1305_SHA256",
  "TLS_AES_128_GCM_SHA256",
  "ECDHE+AESGCM",
  "ECDHE+CHACHA20",
].join(":");
const types = new Map([[".js", "text/javascript"], [".css", "text/css"], [".html", "text/html; charset=utf-8"],
  [".woff2", "font/woff2"], [".svg", "image/svg+xml"], [".png", "image/png"]]);

type Chunk = { file: string; isEntry?: boolean; imports?: string[]; dynamicImports?: string[]; css?: string[]; assets?: string[] };

export function readRemoteWindowsAssets(root: string) {
  const inventory = JSON.parse(readFileSync(join(root, ".dc24h-build.json"), "utf8"));
  if (inventory.schema !== 1 || inventory.version !== WEBADMIN_VERSION || !inventory.files)
    throw Error("WebAdmin build identity mismatch");
  const load = (name: string) => {
    if (!Object.hasOwn(inventory.files, name)) throw Error("Missing WebAdmin manifest entry");
    const data = readFileSync(join(root, name));
    if (createHash("sha256").update(data).digest("hex") !== inventory.files[name]) throw Error("WebAdmin checksum mismatch");
    return data;
  };
  const chunks = JSON.parse(load(".dc24h-vite.json").toString("utf8")) as Record<string, Chunk>;
  const seen = new Set<string>();
  const assets = new Map<string, Buffer>();
  const add = (name: string) => {
    if (!assetPath.test(name)) throw Error("Invalid remote WebAdmin asset");
    if (!assets.has("/" + name)) assets.set("/" + name, load(name));
  };
  const visit = (key: string) => {
    if (seen.has(key)) return;
    if (!Object.hasOwn(chunks, key)) throw Error("Missing remote WebAdmin asset");
    seen.add(key);
    const chunk = chunks[key];
    if (chunk.isEntry && key !== "remote.html") throw Error("Unexpected WebAdmin entry point");
    add(chunk.file);
    for (const asset of [...chunk.css ?? [], ...chunk.assets ?? []]) add(asset);
    for (const imported of [...chunk.imports ?? [], ...chunk.dynamicImports ?? []]) visit(imported);
  };
  visit("remote.html");
  assets.set("/remote.html", load("remote.html"));
  return assets;
}

export function remoteWindowsHttps({ origin, certificate, key }: { origin: string; certificate: string; key: string },
  assets: Map<string, Buffer>, handle: RequestListener) {
  const url = new URL(origin);
  const identity = new X509Certificate(certificate);
  if (url.protocol !== "https:" || url.hostname !== "localhost" ||
      identity.checkHost(url.hostname, { subject: "never", wildcards: false }) !== url.hostname ||
      Date.now() < Date.parse(identity.validFrom) || Date.now() >= Date.parse(identity.validTo))
    throw Error("A certificate for the localhost Remote WebAdmin origin is required");
  const server = createServer({ cert: certificate, key, minVersion: "TLSv1.2", ciphers: cipherSuites, handshakeTimeout: 5000,
    maxHeaderSize: 16_384, keepAliveTimeout: 2000,
  }, (req, res) => {
    if (!(req.socket instanceof TLSSocket) || req.socket.remoteAddress !== "127.0.0.1" || req.socket.servername !== "localhost" ||
        req.headers.host !== url.host || (req.headers.origin !== undefined && req.headers.origin !== origin)) {
      res.writeHead(403, { "Cache-Control": "no-store" }).end();
      return;
    }
    if (req.url?.startsWith("/remote/v1/")) return handle(req, res);
    const target = req.url === "/" ? "/remote.html" : req.url ?? "";
    const asset = assets.get(target);
    if (!asset || req.method !== "GET" || req.headers["transfer-encoding"] ||
        (req.headers["content-length"] && req.headers["content-length"] !== "0")) {
      res.writeHead(404, { "Cache-Control": "no-store" }).end();
      return;
    }
    res.writeHead(200, {
      "Content-Type": types.get(extname(target)) ?? "application/octet-stream",
      "Content-Length": asset.length,
      "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
      "X-Robots-Tag": "noindex, nofollow", "Referrer-Policy": "no-referrer",
      "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
      "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
      "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; object-src 'none'; frame-ancestors 'none'",
    }).end(asset);
  });
  server.requestTimeout = 5000;
  server.headersTimeout = 5000;
  server.maxRequestsPerSocket = 50;
  server.maxConnections = 32;
  return server;
}
