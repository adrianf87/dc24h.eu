import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { request } from "node:https";
import { createInterface } from "node:readline";
import { setTimeout as sleep } from "node:timers/promises";
import { proveWindowsSmtp } from "./windows-stage4-smtp-probe.mjs";

// Run only on an isolated guest after provisioning and starting Stage IV and maintenance.
// Seed disposable Stage IV owner and administrator sessions in the fixture DB.
// Supply one bounded JSON line on stdin: origin, proxyCert, proxyKey, gatewayCa,
// ownerSession, adminSession, and optionally webadminCertificate (staged PEM filename)
// and deployHubCertificate (a custom ADCS bundle prepared by the fixture).
const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
let phase = "input";
try {
  assert(process.platform === "win32" && process.argv.length === 3 && process.argv[2] === "--disposable-local-vm");
  const { value: line } = await input[Symbol.asyncIterator]().next();
  assert(line && line.length <= 65_536);
  const fixture = JSON.parse(line);
  for (const token of [fixture.ownerSession, fixture.adminSession]) assert.match(token, /^[0-9a-f]{64}$/);
  let gatewayCa = new X509Certificate(fixture.gatewayCa).toString();
  const base = { hostname: "127.0.0.1", port: 4278, agent: false, rejectUnauthorized: true,
    cert: fixture.proxyCert, key: fixture.proxyKey,
    servername: fixture.gatewayServerName ?? "localhost" };
  const dispatchCookie = (cookie, endpoint, data, csrf, octets) => new Promise((resolve, reject) => {
    const headers = { Host: "127.0.0.1:4278", Origin: fixture.origin, "X-DC24H-Stage4-IP": "192.0.2.90" };
    if (cookie) headers.Cookie = cookie;
    if (csrf) headers["X-DC24H-Stage4-CSRF"] = csrf;
    const bytes = octets ?? (data === undefined ? undefined : Buffer.from(JSON.stringify(data)));
    if (bytes) {
      headers["Content-Type"] = octets ? "application/octet-stream" : "application/json";
      headers["Content-Length"] = bytes.length;
    }
    const outbound = request({ ...base, ca: gatewayCa, method: bytes ? "POST" : "GET", headers, path: "/stage4/v1/" + endpoint }, incoming => {
      const peer = incoming.socket.getPeerCertificate().fingerprint256;
      let json = "";
      incoming.setEncoding("utf8");
      incoming.on("data", part => {
        json += part;
        if (json.length > 70000) incoming.destroy(Error("oversized response"));
      });
      incoming.on("error", reject);
      incoming.on("end", () => {
        try { resolve({ status: incoming.statusCode, body: JSON.parse(json), peer, cookies: incoming.headers["set-cookie"] ?? [] }); }
        catch { reject(Error("unexpected maintenance response")); }
      });
    });
    outbound.setTimeout(40000, () => outbound.destroy(Error("timeout")));
    outbound.on("error", reject);
    outbound.end(bytes);
  });
  const dispatch = (token, endpoint, data, csrf, octets) =>
    dispatchCookie("__Host-dc24h_stage4_session=" + token, endpoint, data, csrf, octets);
  const successful = reply => {
    assert.equal(reply.status, 200);
    assert.equal(reply.body.schema, 1);
    return reply.body.data;
  };
  if (fixture.smtp) {
    await proveWindowsSmtp(dispatchCookie, fixture.smtp, step => { phase = "live SMTP TLS and Owner sign-in, " + step; });
  }
  phase = "session and permissions";
  const owner = await dispatch(fixture.ownerSession, "session");
  const admin = await dispatch(fixture.adminSession, "session");
  assert.equal(owner.status, 200);
  assert.equal(admin.status, 200);
  assert.equal(owner.body.role, "owner");
  assert.equal(admin.body.role, "administrator");
  assert.equal(owner.body.capabilities.windowsMaintenance, true);
  assert.equal(owner.body.capabilities.geoip, "manage");
  const ownerPost = (operation, fields = {}) => dispatch(fixture.ownerSession, "admin", { operation, ...fields }, owner.body.csrf);
  const adminPost = (operation, fields = {}) => dispatch(fixture.adminSession, "admin", { operation, ...fields }, admin.body.csrf);
  assert.equal((await adminPost("service.restart")).status, 403);
  assert.equal((await dispatch(fixture.ownerSession, "admin", { operation: "service.status" })).status, 403);
  assert.equal(successful(await adminPost("service.status")).activeState, "active");

  phase = "saved configuration";
  const before = successful(await ownerPost("configuration.read"));
  const maximum = Number(before.fields.network_max_connections);
  const next = maximum === 4096 ? 4097 : 4096;
  const change = { revision: before.revision, network_max_connections: String(next) };
  assert.equal((await adminPost("configuration.write", change)).status, 403);
  successful(await ownerPost("configuration.validate", change));
  assert.equal(successful(await ownerPost("configuration.read")).revision, before.revision);
  successful(await ownerPost("configuration.write", change));
  const after = successful(await ownerPost("configuration.read"));
  assert.notEqual(after.revision, before.revision);
  assert.equal(after.fields.network_max_connections, String(next));
  assert.equal((await ownerPost("configuration.write", change)).status, 409);
  successful(await ownerPost("configuration.restore", { revision: after.revision, confirm_idle_off: "1" }));
  assert.equal(successful(await ownerPost("configuration.read")).fields.network_max_connections, String(maximum));

  phase = "MaxMind framing and authorization";
  successful(await dispatch(fixture.adminSession, "maxminddb"));
  const invalid = Buffer.alloc(70 * 1024);
  invalid.writeUInt32BE(1, 0);
  invalid.writeUInt32BE(1, 4);
  invalid.writeUInt32BE(invalid.length - 14, 8);
  assert.equal((await dispatch(fixture.adminSession, "maxminddb", undefined, admin.body.csrf, invalid)).status, 403);
  const invalidReply = await dispatch(fixture.ownerSession, "maxminddb", undefined, owner.body.csrf, invalid);
  assert.equal(invalidReply.status, 400);
  assert.equal(invalidReply.body.error, "invalid_asn_archive");
  if (fixture.geoLitePaths) {
    assert.equal(fixture.geoLitePaths.length, 3);
    const archives = fixture.geoLitePaths.map(path => readFileSync(path));
    const header = Buffer.alloc(12);
    archives.forEach((value, index) => header.writeUInt32BE(value.length, index * 4));
    successful(await dispatch(fixture.ownerSession, "maxminddb", undefined, owner.body.csrf, Buffer.concat([header, ...archives])));
  }

  phase = "certificate status and renewal";
  const certificates = successful(await adminPost("certificates.status"));
  assert.match(certificates.webadmin.staged_directory, /dc24h-maintenance/);
  const renewal = successful(await dispatch(fixture.adminSession, "tls/renewal"));
  assert.equal(typeof renewal.configured, "boolean");
  assert.equal(successful(await dispatch(fixture.adminSession, "tls/renewal/check", {}, admin.body.csrf)).configured, renewal.configured);
  assert.equal((await dispatch(fixture.adminSession, "tls/renewal/run", {}, admin.body.csrf)).status, 403);
  if (fixture.deployHubCertificate) {
    phase = "ADCS certificate deployment";
    const deployment = await ownerPost("certificates.set", { target: "hub", mode: "custom", directory: "" });
    phase += " (HTTP " + deployment.status + ")";
    successful(deployment);
    phase = "ADCS certificate observation";
    // A small backward wall-clock step can temporarily put the reload receipt ahead of the status clock.
    const observationDeadline = performance.now() + 8_000;
    let updated = successful(await dispatch(fixture.ownerSession, "tls/renewal"));
    while ((updated.hub !== "applied" || typeof updated.last_renewal !== "number") &&
           performance.now() < observationDeadline) {
      await sleep(250);
      updated = successful(await dispatch(fixture.ownerSession, "tls/renewal"));
    }
    assert.equal(updated.hub, "applied");
    assert.equal(typeof updated.last_renewal, "number");
  }
  if (fixture.webadminCertificate) {
    if (fixture.gatewayConfig) {
      phase = "invalid loopback TLS candidates";
      const saved = () => createHash("sha256").update(readFileSync(fixture.gatewayConfig)).digest("hex");
      const prior = saved();
      for (const directory of ["weak-qualification", "mismatched-qualification"]) {
        const reply = await ownerPost("certificates.set", {
          target: "webadmin", mode: "letsencrypt", directory: "/windows-acme/" + directory
        });
        assert.equal(reply.status, 409);
        assert.equal(reply.body.error, "invalid_certificate");
        assert.equal(saved(), prior);
        assert.equal((await dispatch(fixture.ownerSession, "session")).peer, owner.peer);
      }
    }
    phase = "loopback TLS certificate deployment";
    const replacement = new X509Certificate(readFileSync(fixture.webadminCertificate));
    const expected = replacement.fingerprint256;
    assert.notEqual(owner.peer, expected);
    const deployment = await ownerPost("certificates.set", { target: "webadmin", mode: "custom", directory: "" });
    phase += " (HTTP " + deployment.status + ")";
    successful(deployment);
    gatewayCa = replacement.toString();
    phase = "loopback TLS certificate observation";
    // The gateway polls every five seconds and may already be reading the
    // previous settings when deployment finishes.
    const observationDeadline = performance.now() + 25_000;
    let changed = false;
    while (performance.now() < observationDeadline) {
      await sleep(500);
      try {
        if ((await dispatch(fixture.ownerSession, "session")).peer === expected) { changed = true; break; }
      } catch (error) {
        if (error?.code !== "DEPTH_ZERO_SELF_SIGNED_CERT") throw error;
      }
    }
    assert(changed, "gateway did not present the staged loopback certificate");
  }
  phase = "Owner service restart";
  assert.equal(successful(await ownerPost("service.restart")).outcome, "succeeded");
  assert.equal(successful(await ownerPost("service.status")).activeState, "active");
  process.stdout.write("Windows Stage IV maintenance probe passed\n");
} catch (error) {
  const code = error?.code;
  const network = code && code !== "ERR_ASSERTION" && /^[A-Z0-9_]{1,80}$/.test(code) ? " (" + code + ")" : "";
  process.stderr.write("Windows Stage IV maintenance probe failed during " + phase + network + "\n");
  process.exitCode = 1;
} finally { input.close(); process.stdin.pause(); }
