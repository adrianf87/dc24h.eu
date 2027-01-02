import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer, request } from "node:http";
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import mariadb from "mariadb";
import { databasePublicGateway } from "../server/public-gateway.ts";
import { publicBackend, PublicUpstreamError } from "../server/public-backend.ts";
import type { PublicBackend } from "../server/public-backend.ts";
import { markDefiniteWriteFailure, openStage4Store } from "../server/stage4-store.ts";
import type { Stage4Store } from "../server/stage4-store.ts";

const ticket = "d".repeat(64);
const csrf = "b".repeat(64);
const origin = "https://stage4.example.test";
const sessionToken = "a".repeat(64);
const password = "Correct horse battery staple 9";
const installDb = process.env.MARIADB_INSTALL_DB ?? "mariadb-install-db";
const serverBinary = process.env.MARIADBD ?? "mariadbd";

async function listen(gateway: ReturnType<typeof databasePublicGateway>) {
  const server = createServer(gateway);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return { server, port: (server.address() as AddressInfo).port };
}

function post(port: number, path: string, body: unknown, headers: Record<string, string>) {
  const encoded = JSON.stringify(body);
  return new Promise<{ status: number; body: Record<string, unknown> }>((resolve, reject) => {
    const req = request({ hostname: "127.0.0.1", port, path, method: "POST",
      headers: { Host: "127.0.0.1:4278", Origin: origin, "X-DC24H-Stage4-IP": "192.0.2.10",
        "Content-Type": "application/json", "Content-Length": String(Buffer.byteLength(encoded)), ...headers },
    }, res => {
      const chunks: Buffer[] = [];
      res.on("data", chunk => chunks.push(chunk as Buffer));
      res.on("end", () => resolve({ status: res.statusCode ?? 0,
        body: JSON.parse(Buffer.concat(chunks).toString()) as Record<string, unknown> }));
    });
    req.on("error", reject);
    req.end(encoded);
  });
}

async function waitForSocket(socket: string, daemon: ChildProcess) {
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    if (daemon.exitCode !== null || daemon.signalCode !== null) {
      throw new Error("disposable MariaDB exited before becoming ready");
    }
    try {
      const db = await mariadb.createConnection({ socketPath: socket, user: "root" });
      await db.end();
      return;
    } catch {
      await new Promise(resolve => setTimeout(resolve, 100));
    }
  }
  throw new Error("disposable MariaDB did not become ready");
}

test("Stage IV reports database unavailability before a write as unavailable", async () => {
  const db = openStage4Store({
    environment: "test",
    socketPath: "/tmp/dc24h-missing-stage4.sock",
    database: "dc24h",
    user: "dc24h",
    password: "unused",
    key: "11".repeat(32),
  });
  const { server, port } = await listen(databasePublicGateway({
    db, backend: {} as PublicBackend, origin, sendCode: async () => false, sendResetLink: async () => false,
  }));
  try {
    const reply = await post(port, "/stage4/v1/login/verify", { code: "12345678" }, {
      "X-DC24H-Stage4-Csrf": db.csrf("login", ticket),
      Cookie: "__Host-dc24h_stage4_email_pending=" + ticket,
    });
    assert.equal(reply.status, 503);
    assert.equal(reply.body.error, "unavailable");
  } finally {
    await db.close();
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});

test("Stage IV reports a marked pre-commit failure as unavailable", async () => {
  const db = {
    allowed: async () => { throw markDefiniteWriteFailure(Error("pool exhausted")); },
    isCsrf: (scope: string, token: string, value: string) =>
      scope === "login" && token === ticket && value === csrf,
  } as unknown as Stage4Store;
  const { server, port } = await listen(databasePublicGateway({
    db, backend: {} as PublicBackend, origin, sendCode: async () => false, sendResetLink: async () => false,
  }));
  try {
    const reply = await post(port, "/stage4/v1/login/verify", { code: "12345678" }, {
      "X-DC24H-Stage4-Csrf": csrf, Cookie: "__Host-dc24h_stage4_email_pending=" + ticket,
    });
    assert.equal(reply.status, 503);
    assert.equal(reply.body.error, "unavailable");
  } finally {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});

test("Stage IV keeps a missing C++ password reply unknown and a definite C++ outage unavailable", async () => {
  const db = {
    session: async (token: string) => token === sessionToken ? {
      token, identity: { id: "7", role: "registered", status: "active", revision: "1" },
    } : null,
    allowed: async () => true,
    isCsrf: (scope: string, token: string, value: string) =>
      scope === "session" ? token === sessionToken && value === csrf : value === csrf,
    csrf: () => csrf,
    revoke: async () => { throw markDefiniteWriteFailure(Error("Session cleanup rolled back")); },
  } as unknown as Stage4Store;
  const backend = {
    change: async (_digest: string, value: string) => {
      if (value === password) throw Error("upstream_timeout");
      if (value === password + "!") throw new PublicUpstreamError(503, "unavailable");
      return true;
    },
  } as unknown as PublicBackend;
  const { server, port } = await listen(databasePublicGateway({
    db, backend, origin, sendCode: async () => false, sendResetLink: async () => false,
  }));
  try {
    const lost = await post(port, "/stage4/v1/password/change", { password }, {
      Cookie: "__Host-dc24h_stage4_session=" + sessionToken, "X-DC24H-Stage4-Csrf": csrf,
    });
    assert.equal(lost.status, 503);
    assert.equal(lost.body.error, "outcome_unknown");
    const down = await post(port, "/stage4/v1/password/change", { password: password + "!" }, {
      Cookie: "__Host-dc24h_stage4_session=" + sessionToken, "X-DC24H-Stage4-Csrf": csrf,
    });
    assert.equal(down.status, 503);
    assert.equal(down.body.error, "unavailable");
    const cleanupFailed = await post(port, "/stage4/v1/password/change", { password: password + "?" }, {
      Cookie: "__Host-dc24h_stage4_session=" + sessionToken, "X-DC24H-Stage4-Csrf": csrf,
    });
    assert.equal(cleanupFailed.status, 503);
    assert.equal(cleanupFailed.body.error, "outcome_unknown");
  } finally {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});

test("password change rethrows a lost C++ reply instead of reporting a refusal", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dc24h-password-reply-"));
  const socket = join(directory, "api.sock");
  const api = createServer((_req, res) => { res.destroy(); });
  try {
    api.listen(socket);
    await once(api, "listening");
    const backend = publicBackend({ socket, token: "c".repeat(64) });
    await assert.rejects(() => backend.change("e".repeat(64), password));
  } finally {
    await new Promise<void>((resolve, reject) => api.close(error => error ? reject(error) : resolve()));
    rmSync(directory, { recursive: true, force: true });
  }
});

test("Stage IV reports a rolled-back pre-commit database error as unavailable", async () => {
  const directory = mkdtempSync(join(tmpdir(), "dc24h-precommit-"));
  const data = join(directory, "data");
  const socket = join(directory, "db.sock");
  const installed = spawnSync(installDb, ["--no-defaults", `--datadir=${data}`, "--auth-root-authentication-method=normal"], {
    encoding: "utf8",
  });
  assert.equal(installed.status, 0, installed.stderr || installed.stdout);
  const mariadbd = spawn(serverBinary, [
    "--no-defaults", `--datadir=${data}`, `--socket=${socket}`, `--pid-file=${join(directory, "db.pid")}`,
    "--skip-networking", "--skip-grant-tables",
  ], { stdio: "ignore" });
  const stopped = once(mariadbd, "close").catch(() => undefined);
  let store: ReturnType<typeof openStage4Store> | undefined;
  let server: ReturnType<typeof createServer> | undefined;
  try {
    await waitForSocket(socket, mariadbd);
    const root = await mariadb.createConnection({ socketPath: socket, user: "root" });
    try {
      await root.query("CREATE DATABASE dc24h");
      await root.query("CREATE TABLE dc24h.dc24h_attempts (bucket BINARY(32) PRIMARY KEY, hits INT NOT NULL, expires_at BIGINT NOT NULL)");
      await root.query("CREATE TRIGGER dc24h.krok2_fail BEFORE INSERT ON dc24h.dc24h_attempts FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'precommit'");
    } finally {
      await root.end();
    }
    store = openStage4Store({
      environment: "test", socketPath: socket, database: "dc24h", user: "root", password: "", key: "11".repeat(32),
    });
    const started = await listen(databasePublicGateway({
      db: store, backend: {} as PublicBackend, origin, sendCode: async () => false, sendResetLink: async () => false,
    }));
    server = started.server;
    const reply = await post(started.port, "/stage4/v1/login/verify", { code: "12345678" }, {
      "X-DC24H-Stage4-Csrf": store.csrf("login", ticket),
      Cookie: "__Host-dc24h_stage4_email_pending=" + ticket,
    });
    assert.equal(reply.status, 503);
    assert.equal(reply.body.error, "unavailable");
  } finally {
    try {
      if (store) await store.close();
      if (server) await new Promise<void>((resolve, reject) => server!.close(error => error ? reject(error) : resolve()));
    } finally {
      mariadbd.kill("SIGTERM");
      await stopped;
      rmSync(directory, { recursive: true, force: true });
    }
  }
});
