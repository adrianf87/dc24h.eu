import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { get } from "node:https";
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { createServer as createTlsServer } from "node:tls";
import { windowsStage4Mailer } from "../server/windows-stage4-mail.ts";
import { windowsStage4Loopback, windowsStage4Runtime } from "../server/windows-stage4-runtime.ts";

const openssl = process.env.DC24H_TEST_OPENSSL || "openssl";

function canGenerateCertificates() {
  const { status } = spawnSync(openssl, ["version"], { windowsHide: true });
  if (process.env.DC24H_TEST_OPENSSL) assert.equal(status, 0, "Configured OpenSSL fixture generator unavailable");
  return status === 0;
}

function identity(directory: string, name: string, subject: string) {
  const key = join(directory, name + ".key"), cert = join(directory, name + ".crt");
  const configFile = join(directory, name + ".cnf");
  // UCRT64 can be installed outside the compiled-in OpenSSL configuration directory.
  writeFileSync(configFile, `[req]\nprompt=no\ndistinguished_name=subject\n[subject]\nCN=${subject}\n`);
  execFileSync(openssl, ["req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "1",
    "-config", configFile, "-keyout", key, "-out", cert], { stdio: "pipe", windowsHide: true });
  return { key: readFileSync(key, "utf8"), cert: readFileSync(cert, "utf8") };
}

const config = {
  activation: "OWNER_WEBADMIN_PUBLIC_ACTIVATION_GO", environment: "production", origin: "https://hub.example.org",
  database: "dc24h_production", host: "127.0.0.1", user: "gateway_production", password: "fixture-password-only-value",
  key: "a".repeat(64), accountTokenFile: "C:\\ProgramData\\dc24h-stage4\\account.token",
  accountAuthoritySid: "S-1-5-80-1234-2345-3456-4567-5678", mailFrom: "sender@example.org",
  tls: { certificate: "-----BEGIN CERTIFICATE-----\n", key: "-----BEGIN PRIVATE KEY-----\n",
    proxyCa: "-----BEGIN CERTIFICATE-----\n", proxyFingerprint: "01:".repeat(31) + "01" },
};

test("Windows Stage IV requires explicit activation and a local production database", () => {
  assert.equal(windowsStage4Runtime(config).origin, config.origin);
  assert.equal(windowsStage4Runtime({ ...config, origin: "http://hub.example.org", allowHttp: true }).allowHttp, true);
  assert.equal(windowsStage4Runtime({ ...config, liveHubControl: true,
    hubTokenFile: "C:\\ProgramData\\dc24h\\gateway.token" }).liveHubControl, true);
  for (const invalid of [
    { activation: undefined }, { allowHttp: "true" }, { origin: "http://hub.example.org" }, { host: "db.example.org" },
    { accountAuthoritySid: "S-1-5-18" }, { accountTokenFile: "C:\\ProgramData\\token:stream" },
    { hubTokenFile: "\\\\remote\\share\\token" }, { database: "mysql" }, { tls: { ...config.tls, proxyFingerprint: "" } },
    { liveHubControl: true }, { liveHubControl: "true", hubTokenFile: "C:\\ProgramData\\dc24h\\gateway.token" },
  ]) assert.throws(() => windowsStage4Runtime({ ...config, ...invalid }));
});

test("Windows Stage IV loopback gateway only accepts its mutual TLS proxy", async t => {
  if (!canGenerateCertificates()) return t.skip("OpenSSL fixture generator unavailable");
  const directory = mkdtempSync(join(tmpdir(), "dc24h-gateway-tls-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const server = identity(directory, "backend", "localhost");
  const proxy = identity(directory, "proxy", "stage4-proxy");
  const other = identity(directory, "other", "other-service");
  let accepted = 0;
  const app = windowsStage4Loopback({ certificate: server.cert, key: server.key, proxyCa: proxy.cert + other.cert,
    proxyFingerprint: new X509Certificate(proxy.cert).fingerprint256,
  }, (_req, res) => { accepted++; res.end("stage4"); });
  t.after(() => { app.closeAllConnections(); app.close(); });
  await new Promise<void>(resolve => app.listen(0, "127.0.0.1", resolve));
  const port = (app.address() as AddressInfo).port;
  const request = (identity?: { key: string; cert: string }, ca = server.cert) => new Promise<number>((resolve, reject) => {
    get({ host: "127.0.0.1", servername: "localhost", port, ca, agent: false, ...identity }, response => {
      response.resume();
      resolve(response.statusCode ?? 0);
    }).once("error", reject);
  });
  await assert.rejects(request(proxy, other.cert));
  await assert.rejects(request());
  await assert.rejects(request(other));
  assert.equal(await request(proxy), 200);
  assert.equal(accepted, 1);
});

test("Windows SMTP refuses to submit credentials or a login code when STARTTLS is absent", async t => {
  let conversation = "";
  const server = createServer(socket => {
    socket.write("220 localhost\r\n");
    socket.on("data", bytes => {
      conversation += bytes;
      if (bytes.toString().startsWith("EHLO ")) socket.write("250-localhost\r\n250 AUTH PLAIN\r\n");
      if (bytes.toString().startsWith("STARTTLS")) socket.end("454 TLS unavailable\r\n");
    });
  });
  t.after(() => server.close());
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const mailer = windowsStage4Mailer({ host: "localhost", port: (server.address() as AddressInfo).port,
    mode: "starttls", user: "test-user", password: "test-pass" }, config.mailFrom);
  assert.equal(await mailer.sendCode("fixture@example.org", "12345678"), false);
  assert.match(conversation, /^EHLO /);
  assert.doesNotMatch(conversation, /^(?:AUTH|MAIL FROM|DATA) /m);
});

test("Windows SMTP delivers OTP and recovery mail after verifying its TLS peer", async t => {
  const { getCACertificates, setDefaultCACertificates } = await import("node:tls");
  if (typeof getCACertificates !== "function" || typeof setDefaultCACertificates !== "function")
    return t.skip("Runtime cannot install an isolated SMTP fixture CA");
  if (!canGenerateCertificates()) return t.skip("OpenSSL fixture generator unavailable");
  const directory = mkdtempSync(join(tmpdir(), "dc24h-smtp-tls-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const { key, cert } = identity(directory, "smtp", "localhost");
  const messages: string[] = [];
  const server = createTlsServer({ key, cert }, socket => {
    let data = "", message: string[] | null = null;
    socket.write("220 localhost\r\n");
    socket.on("data", bytes => {
      data += bytes;
      let end: number;
      while ((end = data.indexOf("\r\n")) !== -1) {
        const line = data.slice(0, end);
        data = data.slice(end + 2);
        if (message) {
          if (line === ".") { messages.push(message.join("\n")); message = null; socket.write("250 queued\r\n"); }
          else message.push(line);
        } else if (line.startsWith("EHLO ")) socket.write("250-localhost\r\n250 AUTH PLAIN\r\n");
        else if (line.startsWith("AUTH PLAIN ")) socket.write("235 authenticated\r\n");
        else if (line.startsWith("MAIL FROM:") || line.startsWith("RCPT TO:")) socket.write("250 accepted\r\n");
        else if (line === "DATA") { message = []; socket.write("354 send message\r\n"); }
        else if (line === "QUIT") socket.end("221 closing\r\n");
        else socket.end("500 unexpected command\r\n");
      }
    });
  });
  t.after(() => server.close());
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const mailer = windowsStage4Mailer({ host: "localhost", port: (server.address() as AddressInfo).port,
    mode: "implicit-tls", user: "test-user", password: "test-pass" }, config.mailFrom);
  assert.equal(await mailer.sendCode("fixture@example.org", "12345678"), false);
  assert.equal(messages.length, 0);
  const trusted = getCACertificates("default");
  setDefaultCACertificates([...trusted, cert]);
  t.after(() => setDefaultCACertificates(trusted));
  assert.equal(await mailer.sendCode("fixture@example.org", "12345678"), true);
  const reset = config.origin + "/#password-reset=" + "a".repeat(64);
  assert.equal(await mailer.sendResetLink("fixture@example.org", reset), true);
  assert.match(messages[0], /sign-in code is: 12345678/);
  assert.ok(messages[1].includes(reset));
});
