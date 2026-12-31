import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { get } from "node:https";
import type { RequestOptions } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { WEBADMIN_VERSION } from "../src/lib/status.ts";
import { encodeRemoteWindowsRequest, remoteWindowsBackend } from "../server/remote-windows-backend.ts";
import { readRemoteWindowsAssets, remoteWindowsHttps } from "../server/remote-windows-http.ts";

test("Windows Remote WebAdmin builds only the fixed password, grant recheck and account health requests", () => {
  const proof = "actor_id=7&proof=" + encodeURIComponent("Shared C++ test proof 43!Ł");
  const form = encodeRemoteWindowsRequest("/api/v1/admin/access", "POST", proof).toString("ascii");
  assert.ok(form.endsWith(`Content-Length: ${proof.length}\r\n\r\n${proof}`));
  assert.doesNotMatch(form, /Authorization:|X-DC24H-Admin-Grant:/i);
  const grant = { grant: "a".repeat(64), apiSession: "b".repeat(32), apiCsrf: "c".repeat(64) };
  const check = encodeRemoteWindowsRequest("/api/v1/management", "GET", "", grant).toString("ascii");
  assert.ok(check.includes(`X-DC24H-Session: ${grant.apiSession}\r\n`));
  assert.throws(() => encodeRemoteWindowsRequest("/api/v1/management", "POST", "", grant));
  assert.throws(() => encodeRemoteWindowsRequest("/api/v1/admin/access", "POST", "actor_id=7&proof=injected&extra=1"));
  assert.throws(() => encodeRemoteWindowsRequest("/api/v1/status", "GET", "", grant));
  assert.throws(() => encodeRemoteWindowsRequest("/api/v1/management", "GET", "", { ...grant, apiCsrf: "x\r\n" }));
});

test("Windows Remote WebAdmin reports a missing native password authority as unavailable", async () => {
  const root = `C:\\dc24h-fixture-${randomUUID()}`;
  const backend = remoteWindowsBackend(root + "\\bin", {
    accountTokenFile: root + "\\account.token", accountAuthoritySid: "S-1-5-80-1-2-3-4-5",
    hubTokenFile: root + "\\hub.token",
  });
  await assert.rejects(backend.call("/api/v1/admin/access", "POST", "actor_id=7&proof=test"), {
    message: "unavailable", status: 503,
  });
});

test("Windows Remote WebAdmin serves only its checksummed Vite dependency tree", t => {
  const directory = mkdtempSync(join(tmpdir(), "dc24h-remote-tree-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  mkdirSync(join(directory, "assets"));
  const entries = {
    ".dc24h-vite.json": JSON.stringify({ "remote.html": { isEntry: true, file: "assets/remote.js", imports: ["shared"] },
      shared: { file: "assets/shared.js" }, "index.html": { isEntry: true, file: "assets/main.js" } }),
    "remote.html": "remote only", "index.html": "local only", "assets/remote.js": "remote script",
    "assets/shared.js": "common script", "assets/main.js": "local script",
  };
  const files = Object.fromEntries(Object.entries(entries).map(([name, data]) => {
    writeFileSync(join(directory, name), data);
    return [name, createHash("sha256").update(data).digest("hex")];
  }));
  writeFileSync(join(directory, ".dc24h-build.json"), JSON.stringify({ schema: 1, version: WEBADMIN_VERSION, files }));
  const assets = readRemoteWindowsAssets(directory);
  assert.deepEqual([...assets.keys()], ["/assets/remote.js", "/assets/shared.js", "/remote.html"]);
  writeFileSync(join(directory, "assets/remote.js"), "tampered");
  assert.throws(() => readRemoteWindowsAssets(directory), /checksum/);
});

test("Windows Remote WebAdmin requires trusted HTTPS, exact SNI and Host on the loopback frontend", async t => {
  if (spawnSync("openssl", ["version"]).status !== 0) return t.skip("OpenSSL fixture generator unavailable");
  const directory = mkdtempSync(join(tmpdir(), "dc24h-remote-https-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const cert = join(directory, "tls.crt"), key = join(directory, "tls.key");
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "1",
    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", key, "-out", cert],
  { stdio: "ignore", windowsHide: true });
  const certificate = readFileSync(cert, "utf8"), origin = "https://localhost:8443";
  const app = remoteWindowsHttps({ origin, certificate, key: readFileSync(key, "utf8") },
    new Map([["/remote.html", Buffer.from("remote-ui")]]), (_req, res) => res.writeHead(204).end());
  t.after(() => { app.closeAllConnections(); app.close(); });
  await new Promise<void>(resolve => app.listen(0, "127.0.0.1", resolve));
  const port = (app.address() as AddressInfo).port;
  const request = (path: string, host = "localhost:8443", servername = "localhost", ca?: string,
    tls?: Pick<RequestOptions, "minVersion" | "maxVersion" | "ciphers">) =>
    new Promise<number>((resolve, reject) => get({ agent: false, hostname: "localhost", family: 4, port, path, servername,
      headers: { Host: host }, ...(ca ? { ca } : {}), ...tls }, response => {
      response.resume(); resolve(response.statusCode ?? 0);
    }).on("error", reject));
  await assert.rejects(request("/"));
  assert.equal(await request("/", "localhost:8443", "", certificate), 403);
  assert.equal(await request("/", "127.0.0.1:8443", "localhost", certificate), 403);
  assert.equal(await request("/", "localhost:8443", "localhost", certificate), 200);
  const tls12 = { minVersion: "TLSv1.2", maxVersion: "TLSv1.2" } as const;
  assert.equal(await request("/", "localhost:8443", "localhost", certificate, {
    ...tls12, ciphers: "ECDHE-RSA-AES128-GCM-SHA256",
  }), 200);
  assert.equal(await request("/", "localhost:8443", "localhost", certificate, {
    minVersion: "TLSv1.3", maxVersion: "TLSv1.3", ciphers: "TLS_AES_128_GCM_SHA256",
  }), 200);
  for (const ciphers of ["ECDHE-RSA-AES128-SHA256", "AES128-GCM-SHA256"])
    await assert.rejects(request("/", "localhost:8443", "localhost", certificate, { ...tls12, ciphers }),
      /alert handshake failure/i);
  assert.equal(await request("/remote/v1/challenge", "localhost:8443", "localhost", certificate), 204);
  for (const path of ["/index.html", "/api/v1/status", "/.dc24h-vite.json", "/remote.html?x=1"])
    assert.equal(await request(path, "localhost:8443", "localhost", certificate), 404);
});
