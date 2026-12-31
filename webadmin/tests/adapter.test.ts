import assert from "node:assert/strict";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { execFile, execFileSync } from "node:child_process";
import {
  chmodSync, chownSync, linkSync, mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer, request } from "node:http";
import type { RequestListener, Server } from "node:http";
import type { AddressInfo } from "node:net";
import { once } from "node:events";
import { preview } from "vite";
import { credentials, localApiPlugin, middleware } from "../server/local-api.ts";
import { snapshot } from "./fixtures.ts";

const token = "a".repeat(64);
const statusPath = "/admin-api/v1/status";
const healthPath = "/admin-api/v1/health";

test("Vite preview serves the static page and bundles", async t => {
  const root = mkdtempSync(join(tmpdir(), "dc24h-vite-preview-"));
  const dist = join(root, "dist");
  let server: Awaited<ReturnType<typeof preview>> | undefined;
  t.after(async () => {
    try { await server?.close(); }
    finally { rmSync(root, { recursive: true, force: true }); }
  });
  mkdirSync(join(dist, "assets"), { recursive: true });
  writeFileSync(join(dist, "preview.html"), "<h1>Static preview</h1>");
  writeFileSync(join(dist, "index.html"), "<h1>Local WebAdmin</h1>");
  writeFileSync(join(dist, "remote.html"), "<h1>Remote WebAdmin</h1>");
  writeFileSync(join(dist, ".dc24h-build.json"), "{}");
  writeFileSync(join(dist, "assets", "panel.js"), "export const preview = true;");
  writeFileSync(join(dist, "assets", "notes.txt"), "Local notes");
  server = await preview({
    root, configFile: false, plugins: [localApiPlugin()],
    preview: { host: "127.0.0.1", port: 0, strictPort: true },
  });
  const { port } = server.httpServer.address() as AddressInfo;
  const read = async (path: string) => {
    const response = await fetch(`http://127.0.0.1:${port}${path}`, { signal: AbortSignal.timeout(2000) });
    return { status: response.status, text: await response.text() };
  };
  for (const path of ["/", "/index.html", "/preview.html?lang=pl"]) {
    assert.deepEqual(await read(path), { status: 200, text: "<h1>Static preview</h1>" }, path);
  }
  assert.deepEqual(await read("/assets/panel.js"), { status: 200, text: "export const preview = true;" });
  for (const path of ["/.dc24h-build.json", "/assets/notes.txt", "/remote.html",
    "/api/v1/health", statusPath, "/unknown-page"]) {
    assert.equal((await read(path)).status, 403, path);
  }
});

async function listen(server: Server, ...args: [string] | [number, string]) {
  const started = once(server, "listening");
  if (typeof args[0] === "string") server.listen(args[0]);
  else server.listen(args[0], args[1]);
  await started;
}

async function stop(server: Server) {
  if (!server.listening) return;
  await new Promise<void>((resolve, reject) => {
    server.close(error => error ? reject(error) : resolve());
    server.closeAllConnections();
  });
}

async function fixture(t: TestContext, handle?: RequestListener) {
  const directory = mkdtempSync(join(tmpdir(), "dc24h-adapter-test-"));
  const runtime = join(directory, "runtime");
  mkdirSync(runtime, { mode: 0o700 });
  const socket = join(runtime, "hub.sock");
  const file = join(runtime, "admin.token");
  const environment = { DC24H_API_SOCKET: socket, DC24H_API_TOKEN_FILE: file };
  writeFileSync(file, token + "\n", { mode: 0o600 });
  const upstream = createServer(handle ?? ((req, res) => {
    res.setHeader("Content-Type", "application/json");
    if (req.url === "/api/v1/health") res.end(JSON.stringify({ status: "ok", secret: token }));
    else if (req.url === "/api/v1/users") res.end(JSON.stringify({ schema: 1, truncated: false, users: [], secret: token }));
    else res.end(JSON.stringify({ ...snapshot, secret: token }));
  }));
  const backendRequests: { path?: string; authorization?: string }[] = [];
  upstream.on("request", req => backendRequests.push({ path: req.url, authorization: req.headers.authorization }));
  let adapter: Server | undefined;
  t.after(async () => {
    if (adapter) await stop(adapter);
    await stop(upstream);
    rmSync(directory, { recursive: true, force: true });
  });
  const startUpstream = async () => {
    await listen(upstream, socket);
    chmodSync(socket, 0o600);
  };
  await startUpstream();
  let handler = middleware(credentials(environment));
  adapter = createServer((req, res) => handler(req, res, () => {
    res.writeHead(404);
    res.end();
  }));
  await listen(adapter, 0, "127.0.0.1");
  const { port } = adapter.address() as AddressInfo;

  function send(path = statusPath, options: { method?: string; headers?: Record<string, string>; body?: string } = {}) {
    return request({ host: "127.0.0.1", port, path, agent: false, method: options.method, headers: options.headers });
  }

  async function get(path = statusPath, options: Parameters<typeof send>[1] = {}) {
    const req = send(path, options);
    const response = once(req, "response");
    req.end(options.body);
    const [res] = await response;
    const chunks: Buffer[] = [];
    for await (const chunk of res) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString();
    return { status: res.statusCode, body: body && JSON.parse(body), headers: res.headers };
  }
  return {
    directory, runtime, file, socket, environment, upstream, backendRequests, port, get, send, startUpstream,
    restartAdapter: () => { handler = middleware(credentials(environment)); },
  };
}

test("adapter reads status, health and users and always supplies its own credential", async t => {
  const { get, backendRequests } = await fixture(t);
  const status = await get(statusPath, { headers: { Authorization: "Bearer browser-controlled" } });
  assert.equal(status.status, 200);
  assert.deepEqual(status.body, snapshot);
  assert.equal(status.headers["cache-control"], "no-store");
  assert.equal(status.headers["x-content-type-options"], "nosniff");
  const health = await get(healthPath);
  assert.equal(health.status, 200);
  assert.deepEqual(health.body, { status: "ok" });
  assert.deepEqual((await get("/admin-api/v1/users")).body, { schema: 1, truncated: false, users: [] });
  assert.deepEqual(backendRequests, ["/api/v1/status", "/api/v1/health", "/api/v1/users"].map(
    path => ({ path, authorization: "Bearer " + token }),
  ));
});

test("adapter reports the age of an old reactor sample even when the API answers", async t => {
  const observed_unix_ms = Date.now() - 20_000;
  const { get } = await fixture(t, (_req, res) => {
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ ...snapshot, observation: { schema: 1, observed_unix_ms } }));
  });
  const response = await get();
  assert.equal(response.status, 200);
  assert.equal(response.body.observation.observed_unix_ms, observed_unix_ms);
  assert.ok(response.body.observation.source_age_ms >= 20_000);
  assert.ok(response.body.observation.source_age_ms <= Date.now() - observed_unix_ms);
});

test("the users adapter carries all 64 heavily escaped rows and projects the read-only response", async t => {
  const symbols = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const users = Array.from({ length: 64 }, (_, index) => {
    const suffix = symbols[Math.floor(index / symbols.length)] + symbols[index % symbols.length];
    return {
      session: (18446744073709551615n - BigInt(index)).toString(),
      sid: `AB${suffix}`, nickname: suffix + "\\".repeat(62), transport: "adcs", role: "administrator",
      public_muted: false, private_muted: false,
    };
  });
  const directory = { schema: 1, truncated: false, users };
  const body = JSON.stringify({ ...directory, moderation_instance: "a".repeat(32),
    users: [{ ...users[0], cid: "private", ip: "private", account: "private", description: "private" }, ...users.slice(1)],
  });
  assert.ok(Buffer.byteLength(JSON.stringify(directory)) > 16_384);
  const { get } = await fixture(t, (_req, res) => {
    res.setHeader("Content-Type", "application/json");
    res.end(body);
  });
  const response = await get("/admin-api/v1/users");
  assert.equal(response.status, 200);
  assert.deepEqual(response.body, directory);
});

test("read-only adapter rejects other routes, methods, GET bodies and foreign browser origins", async t => {
  const { get, backendRequests } = await fixture(t);
  for (const [path, status] of [[statusPath + "?extra=1", 404], ["/admin-api/v1/no-such-route", 404],
    ["/admin-api/v1/accounts", 404], ["/admin-api/v1/health/", 404]] as const) {
    assert.equal((await get(path)).status, status, path);
  }
  for (const method of ["HEAD", "POST"]) {
    const result = await get(statusPath, { method });
    assert.equal(result.status, 405);
    assert.equal(result.headers.allow, "GET");
  }
  assert.equal((await get(statusPath, { headers: { "Content-Length": "1" }, body: "x" })).status, 400);
  assert.equal((await get(healthPath, { headers: { "Transfer-Encoding": "chunked" }, body: "x" })).status, 400);
  for (const [name, value] of [["Origin", "https://foreign.example"], ["Sec-Fetch-Site", "cross-site"], ["Host", "foreign.example"]]) {
    const result = await get(statusPath, { headers: { [name]: value } });
    assert.equal(result.status, 403);
  }
  assert.deepEqual(backendRequests, []);
});

test("upstream errors use fixed responses and JSON must have the expected media type and schema", async t => {
  let type: string | string[] | undefined = "application/json";
  let body = JSON.stringify(snapshot);
  let status = 200;
  const { get } = await fixture(t, (_req, res) => {
    res.statusCode = status;
    if (type !== undefined) res.setHeader("Content-Type", type);
    res.end(body);
  });
  for (const mediaType of ["Application/JSON", "application/json; charset=utf-8"]) {
    type = mediaType;
    assert.equal((await get()).status, 200);
  }
  for (const mediaType of [undefined, "text/html", "application/jsonp", "application/json; charset=latin1",
    "application/json, text/plain", "application/problem+json", ["application/json", "application/json"]]) {
    type = mediaType;
    assert.deepEqual((await get()).body, { error: "invalid_api_response" });
  }
  type = "application/json";
  body = "{broken";
  assert.deepEqual((await get()).body, { error: "invalid_api_response" });
  body = JSON.stringify({ ...snapshot, api_version: "v2" });
  assert.deepEqual((await get()).body, { error: "incompatible_api_version" });
  body = JSON.stringify({ secret: token });
  status = 401;
  assert.deepEqual((await get()).body, { error: "api_unauthorized" });
  status = 429;
  const overloaded = await get();
  assert.equal(overloaded.status, 429);
  assert.deepEqual(overloaded.body, { error: "api_busy" });
  status = 503;
  assert.deepEqual((await get()).body, { error: "api_unavailable" });
});

test("response byte cap, deadline and upstream truncation release slots", async t => {
  let behavior = "exact";
  const base = JSON.stringify({ ...snapshot, padding: "" });
  const { get } = await fixture(t, (_req, res) => {
    res.setHeader("Content-Type", "application/json");
    if (behavior === "timeout") return;
    if (behavior === "truncated") {
      res.setHeader("Content-Length", "100");
      res.write("{", () => res.destroy());
      return;
    }
    const size = 24 * 1024 + (behavior === "exact" ? 0 : 1);
    res.end(base.slice(0, -2) + "x".repeat(size - Buffer.byteLength(base)) + '"}');
  });
  assert.equal((await get()).status, 200);
  behavior = "over";
  assert.deepEqual((await get()).body, { error: "invalid_api_response" });
  behavior = "truncated";
  assert.deepEqual((await get()).body, { error: "api_unavailable" });
  behavior = "timeout";
  const limited = await Promise.all(Array.from({ length: 9 }, () => get()));
  assert.equal(limited.filter(value => value.status === 429).length, 1);
  assert.equal(limited.filter(value => value.status === 504 && value.body.error === "api_timeout").length, 8);
  behavior = "exact";
  assert.equal((await get()).status, 200);
});

test("closing downstream clients frees pending upstream slots", async t => {
  let stall = true;
  const { upstream, get, send } = await fixture(t, (_req, res) => {
    if (!stall) res.writeHead(200, { "Content-Type": "application/json" }).end('{"status":"ok"}');
  });
  for (let index = 0; index < 8; index++) {
    const received = once(upstream, "request");
    const client = send();
    client.on("error", () => {});
    client.end();
    const [, response] = await received;
    const closed = once(response, "close");
    client.destroy();
    await closed;
  }
  stall = false;
  assert.deepEqual((await get(healthPath)).body, { status: "ok" });
});

test("token file and runtime directory must satisfy the local credential checks", async t => {
  const { directory, environment, file, socket, runtime } = await fixture(t);
  assert.deepEqual(credentials(environment), { socket, token });
  assert.equal(credentials({}), null);
  const invalid = (env = environment, webRoot?: string) =>
    assert.throws(() => credentials(env, webRoot), /^Error: Invalid local API adapter configuration$/);
  invalid({ ...environment, DC24H_API_TOKEN_FILE: "" });
  invalid(environment, directory);
  for (const [target, mode, restored] of [[file, 0o644, 0o600], [socket, 0o660, 0o600],
    [runtime, 0o750, 0o700], [directory, 0o777, 0o700]] as const) {
    chmodSync(target, mode);
    invalid();
    chmodSync(target, restored);
  }
  const link = join(runtime, "link");
  for (const create of [symlinkSync, linkSync]) {
    create(file, link);
    invalid({ ...environment, DC24H_API_TOKEN_FILE: link });
    if (create === linkSync) invalid();
    rmSync(link);
  }
  const alias = join(directory, "runtime-link");
  symlinkSync(runtime, alias);
  invalid({ ...environment, DC24H_API_SOCKET: join(alias, "hub.sock") });
  execFileSync("mkfifo", [link]);
  invalid({ ...environment, DC24H_API_TOKEN_FILE: link });
  if (process.geteuid?.() === 0) {
    chownSync(file, 65534, 65534);
    invalid();
    chownSync(file, 0, 0);
  }
  for (const content of [token.slice(1), "x".repeat(64), token + "\n\n", token.repeat(2000), "á".repeat(32)]) {
    writeFileSync(file, content);
    invalid();
  }
});

test("socket replacement and unsafe ancestors fail closed until the adapter restarts", async t => {
  const { directory, get, backendRequests, upstream, startUpstream, restartAdapter, runtime, file } = await fixture(t);
  assert.equal((await get()).status, 200);
  chmodSync(directory, 0o777);
  assert.deepEqual((await get()).body, { error: "api_unavailable" });
  chmodSync(directory, 0o700);
  assert.equal((await get()).status, 200);
  await stop(upstream);
  await startUpstream();
  assert.deepEqual((await get()).body, { error: "api_unavailable" });
  assert.equal(backendRequests.length, 2);
  restartAdapter();
  assert.equal((await get()).status, 200);
  await stop(upstream);
  renameSync(runtime, runtime + "-old");
  mkdirSync(runtime, { mode: 0o700 });
  writeFileSync(file, token, { mode: 0o600 });
  await startUpstream();
  assert.deepEqual((await get()).body, { error: "api_unavailable" });
  assert.equal(backendRequests.length, 3);
  restartAdapter();
  assert.equal((await get()).status, 200);
});

test("the documented local trust boundary includes a second local UID", { skip: process.geteuid?.() !== 0 }, async t => {
  const { port } = await fixture(t);
  const target = "http://127.0.0.1:" + port + healthPath;
  const program = `
    const response = await fetch(process.argv[1], { signal: AbortSignal.timeout(2000) });
    if (!response.ok) process.exit(1);
    process.stdout.write(await response.text());
  `;
  const result = await new Promise<string>((resolve, reject) => {
    // The test runner alone changes the UID. The client makes an ordinary
    // request to this fixture's read-only health endpoint.
    execFile(process.execPath, ["--input-type=module", "-e", program, target], {
      uid: 65534, gid: 65534, cwd: tmpdir(), timeout: 5000,
    }, (error, stdout) => error ? reject(error) : resolve(stdout));
  });
  assert.deepEqual(JSON.parse(result), { status: "ok" });
});
