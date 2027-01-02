import assert from "node:assert/strict";
import { test } from "node:test";
import { invokePrivateProgram } from "../server/private-native-program.ts";
import { PublicUpstreamError } from "../server/public-backend.ts";
import { encodeWindowsStage4Request, parseWindowsStage4Response, windowsStage4Transport } from "../server/windows-stage4-transport.ts";
import { quotedBanBatch } from "./fixtures.ts";

const access = "/api/v1/admin/access";
const token = { actor: "7", role: "owner" as const, grant: "a".repeat(64), session: "b".repeat(32), csrf: "c".repeat(64) };

function response(data: string | Buffer, status = "200 OK", extraHeaders = "", size?: number): Buffer {
  const body = typeof data === "string" ? Buffer.from(data) : data;
  return Buffer.concat([Buffer.from(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Type: application/json; charset=utf-8\r\n` +
    `${extraHeaders}Content-Length: ${size ?? body.length}\r\n\r\n`), body]);
}

test("Windows Stage IV bridge writes bounded strict form requests without a transport bearer header", () => {
  const body = new URLSearchParams({ action: "prove", account_name: "Łukasz", proof: "synthetic-password" }).toString();
  const request = encodeWindowsStage4Request(access, "POST", body).toString("ascii");
  assert.ok(request.startsWith(`POST ${access} HTTP/1.1\r\nHost: localhost\r\n`));
  assert.ok(request.endsWith(`Content-Length: ${body.length}\r\n\r\n${body}`));
  assert.doesNotMatch(request, /Authorization:|Łukasz|Transfer-Encoding:|X-DC24H-Admin-Grant:/i);
  assert.throws(() => encodeWindowsStage4Request(access, "POST", "proof=before\r\nafter"));
  assert.throws(() => encodeWindowsStage4Request(access, "POST", "x".repeat(7001)));
  assert.throws(() => encodeWindowsStage4Request(access, "POST", body, token),
    (error: unknown) => error instanceof PublicUpstreamError && error.status === 501);
  assert.throws(() => encodeWindowsStage4Request(access, "GET", ""),
    (error: unknown) => error instanceof PublicUpstreamError && error.status === 501);
});

test("Windows Stage IV bridge carries a fully escaped five-entry ban batch", () => {
  const path = "/api/v1/stage4/admin";
  const body = new URLSearchParams({ operation: "bans.batch.preview", entries: JSON.stringify(quotedBanBatch),
    session_digest: "a".repeat(64) }).toString();
  assert.ok(body.length > 7000);
  const wire = encodeWindowsStage4Request(path, "POST", body).toString("ascii");
  assert.ok(wire.length > 8192);
  assert.ok(wire.endsWith("Content-Length: " + body.length + "\r\n\r\n" + body));
  assert.throws(() => encodeWindowsStage4Request(access, "POST", body));
});

test("Windows Stage IV bridge carries both byte-limit welcomes in one audited edit", () => {
  const path = "/api/v1/stage4/hub/welcome";
  const form = new URLSearchParams({ operation: "hub.welcome.set", role: "operator", message: "Ż".repeat(512),
    expected: "ł".repeat(512), session_digest: "a".repeat(64) }).toString();
  const wire = encodeWindowsStage4Request(path, "POST", form).toString("ascii");
  assert.ok(wire.startsWith(`POST ${path} HTTP/1.1\r\n`));
  assert.ok(wire.endsWith(`Content-Length: ${form.length}\r\n\r\n${form}`));
  assert.throws(() => encodeWindowsStage4Request(path, "GET", ""));
});

test("Windows Stage IV bridge requires exact response framing and UTF-8 before interpreting C++ results", () => {
  const json = '{"account":{"name":"Łukasz"}}';
  assert.deepEqual(parseWindowsStage4Response(response(json)), { account: { name: "Łukasz" } });
  assert.throws(() => parseWindowsStage4Response(response('{"error":"service_refused"}', "403 Forbidden")),
    (error: unknown) => error instanceof PublicUpstreamError && error.status === 403 && error.code === "service_refused");
  for (const invalid of [
    response(json, "200 OK", "content-type: application/json\r\n"),
    response(json, "200 OK", "Content-Length: 1\r\n"),
    response(json, "200 OK", "Transfer-Encoding: chunked\r\n"),
    response(json, "200 OK", "Extra: " + "a".repeat(1024) + "\r\n"),
    response(json, "200 OK", "", Buffer.byteLength(json) - 1),
    response(json, "200 OK", "", Buffer.byteLength(json) + 1),
    response(Buffer.from([0x22, 0xff, 0x22])),
    response(json.padEnd(65_537, " ")),
    Buffer.from(response(json).toString().replaceAll("\r\n", "\n")),
  ]) assert.throws(() => parseWindowsStage4Response(invalid), /^Error: invalid_api_response$/);
});

test("Windows Stage IV transport rejects unsupported paths without launching a helper", async () => {
  const transport = windowsStage4Transport({ executable: "C:\\Program Files\\dc24h\\bin\\dc24h-account-admin.exe",
    tokenFile: "C:\\ProgramData\\dc24h-webadmin\\bridge.token" });
  await assert.rejects(transport("/api/v1/stage4/hub/maxminddb", "GET"),
    (error: unknown) => error instanceof PublicUpstreamError && error.status === 501);
  const livePath = "/api/v1/stage4/hub/kick";
  const form = "confirm=KICK&session_digest=" + "d".repeat(64);
  await assert.rejects(transport(livePath, "POST", form),
    (error: unknown) => error instanceof PublicUpstreamError && error.status === 501);
  assert.match(encodeWindowsStage4Request(livePath, "POST", form).toString("ascii"), /^POST \/api\/v1\/stage4\/hub\/kick HTTP\/1\.1/);
  for (const path of [livePath + "?retry=1", "/api/v1/hub/kick", "/api/v1/stage4/hub/restart"]) {
    assert.throws(() => encodeWindowsStage4Request(path, "POST", form),
      (error: unknown) => error instanceof PublicUpstreamError && error.status === 501);
  }
  assert.throws(() => windowsStage4Transport({ executable: "C:\\Program Files\\dc24h\\bin\\cmd.exe",
    tokenFile: "C:\\ProgramData\\dc24h-webadmin\\bridge.token" }));
  assert.throws(() => windowsStage4Transport({ executable: "C:\\Program Files\\dc24h\\bin\\dc24h-account-admin.exe",
    tokenFile: "\\\\server\\share\\bridge.token" }));
});

test("native WebAdmin helper scrubs input and reports subprocess failure without forwarding diagnostics", async () => {
  const input = Buffer.from("synthetic-stdin-only");
  const stdout = await invokePrivateProgram(process.execPath, ["-e", 'process.stdin.pipe(process.stdout)'], input, 4000, 100);
  assert.equal(stdout.toString(), "synthetic-stdin-only");
  assert.deepEqual(input, Buffer.alloc(input.length));
  stdout.fill(0);
  const secret = Buffer.from("synthetic-secret");
  await assert.rejects(invokePrivateProgram(process.execPath,
    ["-e", "process.stdin.pipe(process.stderr); process.exitCode = 1"], secret, 4000, 100),
  /^Error: native_helper_unavailable$/);
  await assert.rejects(invokePrivateProgram(process.execPath,
    ["-e", 'process.stdout.write("x".repeat(200))'], Buffer.alloc(0), 4000, 100), /^Error: native_helper_unavailable$/);
  assert.deepEqual(secret, Buffer.alloc(secret.length));
});
