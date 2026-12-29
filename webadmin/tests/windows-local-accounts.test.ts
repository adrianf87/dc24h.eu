import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer, request } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { middleware } from "../server/local-api.ts";
import { encodeWindowsLocalRequest } from "../server/windows-local-accounts.ts";

const origin = "https://localhost:5173";
const service = "/admin-api/v1/management/hub/";
const access = { grant: "ab".repeat(32), session: "cd".repeat(16), csrf: "ef".repeat(32) };
const accessHeaders = { "X-DC24H-Admin-Grant": access.grant, "X-DC24H-Session": access.session, "X-DC24H-Csrf": access.csrf };

test("Windows local account wire keeps request credentials off the command line", () => {
  const body = Buffer.from("confirm=RESTART");
  const wire = encodeWindowsLocalRequest({ path: "/api/v1/management/hub/restart", method: "POST", access, body }).toString("ascii");
  assert.ok(wire.startsWith("POST /api/v1/management/hub/restart HTTP/1.1\r\nHost: localhost\r\n"));
  assert.match(wire, new RegExp("X-DC24H-Session: " + access.session + "\\r\\n"));
  assert.match(wire, /Content-Length: 15\r\n\r\nconfirm=RESTART$/);
  assert.ok(!wire.includes("Authorization:"));
  assert.throws(() => encodeWindowsLocalRequest({ path: "/api/v1/status\r\nFoo", method: "GET" }));
  assert.throws(() => encodeWindowsLocalRequest({ path: "/api/v1/status", method: "GET", body }));
  assert.throws(() => encodeWindowsLocalRequest({ path: "/api/v1/admin/access", method: "POST", body: Buffer.alloc(7001) }));
  assert.throws(() => encodeWindowsLocalRequest({ path: "/api/v1/admin/access", method: "POST", body, access: { ...access, session: "\r\n" } }));
});

test("Windows local bridge applies local grant and origin checks and preserves uncertain writes", async () => {
  const source = { executable: "C:\\Program Files\\dc24h\\bin\\dc24h.exe", tokenFile: "C:\\Private\\status.token" };
  assert.throws(() => middleware(source, true));
  let submissions = 0;
  const dispatch = middleware(source, true, { origin, native: async call => {
    assert.deepEqual(call.access, access);
    assert.equal(call.signal.aborted, false);
    submissions++;
    if (call.path === "/api/v1/management/hub/status" && call.method === "GET") {
      assert.equal(call.timeout, 15_000);
      return { status: 200, data: { schema: 1, available: true, unit: "dc24h", load_state: "loaded",
        active_state: "active", sub_state: "running", result: "success", secret: "strip" } };
    }
    assert.equal(call.path, "/api/v1/management/hub/restart");
    assert.equal(call.timeout, 35_000);
    assert.equal(call.body?.toString(), "confirm=RESTART");
    throw Error("transport failed after dispatch");
  } });
  const server = createServer((req, res) => dispatch(req, res, () => res.writeHead(404).end()));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const port = (server.address() as AddressInfo).port;
  const call = (path: string, method: string, headers: Record<string, string>, body?: string) => new Promise<{
    status?: number; data: unknown;
  }>((resolve, reject) => {
    const operation = request({ hostname: "127.0.0.1", port, path: service + path, method, headers: { Host: "localhost:5173", ...headers } }, response => {
      response.setEncoding("utf8");
      let data = "";
      response.on("data", chunk => { data += chunk; });
      response.on("end", () => resolve({ status: response.statusCode, data: JSON.parse(data) }));
    });
    operation.on("error", reject);
    operation.end(body);
  });
  try {
    assert.equal((await call("status", "GET", {})).status, 401);
    assert.equal((await call("status", "GET", { ...accessHeaders, Origin: "http://localhost:5173" })).status, 403);
    const body = "confirm=RESTART";
    const form = { Origin: origin, "X-DC24H-Admin": "1", "Content-Type": "application/x-www-form-urlencoded", "Content-Length": String(body.length) };
    assert.equal((await call("restart", "POST", { ...form, "X-DC24H-Admin-Grant": access.grant }, body)).status, 403);
    assert.equal(submissions, 0);
    assert.deepEqual(await call("status", "GET", accessHeaders), { status: 200, data: { schema: 1, available: true,
      unit: "dc24h", load_state: "loaded", active_state: "active", sub_state: "running", result: "success" } });
    assert.deepEqual(await call("restart", "POST", { ...form, ...accessHeaders }, body), { status: 503, data: { error: "outcome_unknown" } });
    assert.equal(submissions, 2);
  } finally {
    server.close();
    server.closeAllConnections();
    await once(server, "close");
  }
});
