import type { TestContext } from "node:test";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer, request } from "node:http";
import type { RequestListener, Server } from "node:http";
import type { AddressInfo } from "node:net";
import { once } from "node:events";
import { credentials, middleware } from "../server/local-api.ts";
import { snapshot } from "./fixtures.ts";
import { statusPath, token } from "./adapter-fixture.ts";

async function listen(server: Server, ...args: [string] | [number, string]) {
  const started = once(server, "listening");
  if (typeof args[0] === "string") server.listen(args[0]);
  else server.listen(args[0], args[1]);
  await started;
}

export async function stop(server: Server) {
  if (!server.listening) return;
  await new Promise<void>((resolve, reject) => {
    server.close(error => error ? reject(error) : resolve());
    server.closeAllConnections();
  });
}

export async function fixture(t: TestContext, handle?: RequestListener) {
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
  adapter.once("close", () => handler.close());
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
    restartAdapter: () => {
      const replacement = middleware(credentials(environment));
      handler.close();
      handler = replacement;
    },
  };
}
