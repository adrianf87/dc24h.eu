import assert from "node:assert/strict";
import { createServer, request } from "node:http";
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { readAdminInput } from "../server/public-admin.ts";
import { publicGateway } from "../server/public-gateway.ts";
import type { PublicGatewayDependencies } from "../server/public-gateway.ts";
import { PUBLIC_WEBADMIN_ORIGIN } from "../server/public-email-code.ts";

const create = (password: string) => readAdminInput({ operation: "accounts.create", name: "ProbeUser", password });
const reset = (password: string) => readAdminInput({
  operation: "accounts.reset", id: "7", revision: "1", password,
});

test("WebAdmin account passwords use the hub scalar, byte and Unicode policy", () => {
  const eightEmoji = "😀".repeat(8);
  const loneSurrogate = "abcdefghijklmn\uD800";
  const fifteenEmoji = Array.from({ length: 15 }, (_, index) => String.fromCodePoint(0x1F600 + index)).join("");
  assert.equal([...eightEmoji].length, 8);
  assert.equal(eightEmoji.length, 16);
  assert.equal(create(eightEmoji), null);
  assert.equal(reset(eightEmoji), null);
  assert.equal(create(loneSurrogate), null);
  assert.equal(reset(loneSurrogate), null);
  assert.equal(create("a".repeat(14)), null);
  assert.equal(create("\u0800".repeat(400)), null);
  assert.equal(create("a".repeat(15))?.values.password, "a".repeat(15));
  assert.equal(create("😀".repeat(15))?.values.password, "😀".repeat(15));
  assert.equal(create("  A long password  ")?.values.password, "  A long password  ");
  assert.equal(create(fifteenEmoji)?.values.password, fifteenEmoji);
  assert.equal(create("password\u0080value!")?.values.password, "password\u0080value!");
  assert.equal(reset("  A long password  ")?.values.password, "  A long password  ");
});

test("Stage IV login refuses invalid UTF-8 password bytes instead of rewriting them", async () => {
  const proofs: string[] = [];
  const grant = { actor: "7", role: "owner" as const, grant: "a".repeat(64),
    session: "b".repeat(32), csrf: "c".repeat(64) };
  const deps = {
    backend: {
      verifyPassword: async (actor: string, proof: string) => {
        proofs.push(proof);
        return actor === "7" && proof === "synthetic-password" ? grant : null;
      },
      reauthorize: async () => true,
      summary: async () => ({ server: { running: true } }),
    },
    email: { healthy: () => true, forActor: (actor: string) =>
      actor === "7" ? "bound@example.test" : null },
    sendCode: async () => true,
    limiter: { healthy: () => true, hit: () => false },
    auditHealthy: () => true,
    audit: () => {},
  } as unknown as PublicGatewayDependencies;
  const server = createServer(publicGateway(deps));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const port = (server.address() as AddressInfo).port;
  const call = (path: string, body?: Buffer, headers: Record<string, string> = {}) =>
    new Promise<{ code: number; body: Record<string, unknown>; cookies: string[] }>((resolve, reject) => {
      const req = request({ hostname: "127.0.0.1", port, path, method: body ? "POST" : "GET",
        headers: { Host: "127.0.0.1:4278", ...(body ? {
          Origin: PUBLIC_WEBADMIN_ORIGIN, "Content-Type": "application/json",
          "Content-Length": String(body.length),
        } : {}), ...headers } }, res => {
        const chunks: Buffer[] = [];
        res.on("data", chunk => chunks.push(chunk));
        res.on("end", () => {
          try {
            resolve({ code: res.statusCode ?? 0,
              body: JSON.parse(Buffer.concat(chunks).toString()) as Record<string, unknown>,
              cookies: res.headers["set-cookie"] ?? [] });
          } catch (error) { reject(error); }
        });
      });
      req.on("error", reject);
      req.end(body);
    });
  try {
    const initial = await call("/stage4/v1/challenge");
    assert.equal(initial.code, 200);
    const raw = Buffer.concat([
      Buffer.from('{"actor_id":"7","password":"synthetic-passwor'),
      Buffer.from([0xff]),
      Buffer.from('"}'),
    ]);
    const refused = await call("/stage4/v1/login/send", raw, {
      Cookie: initial.cookies[0]!.split(";")[0]!,
      "X-DC24H-Stage4-Csrf": initial.body.csrf as string,
    });
    assert.equal(refused.code, 400);
    assert.deepEqual(proofs, []);
  } finally {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});
