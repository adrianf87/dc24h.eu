import assert from "node:assert/strict";
import { createServer, request } from "node:http";
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { databasePublicGateway } from "../server/public-gateway.ts";
import type { PublicBackend } from "../server/public-backend.ts";
import type { Stage4Store } from "../server/stage4-store.ts";

const ticket = "d".repeat(64);
const csrf = "b".repeat(64);
const origin = "https://stage4.example.test";

test("Stage IV reports an unknown email verification outcome instead of a refusal", async () => {
  const db = {
    allowed: async () => true,
    isCsrf: (scope: string, token: string, value: string) =>
      (scope === "login" || scope === "register") && token === ticket && value === csrf,
    verify: async () => { throw Error("database commit acknowledgement lost"); },
  } as unknown as Stage4Store;
  const backend = {} as unknown as PublicBackend;
  const server = createServer(databasePublicGateway({
    db, backend, origin, sendCode: async () => false, sendResetLink: async () => false,
  }));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const port = (server.address() as AddressInfo).port;
  const call = (path: string) =>
    new Promise<{ status: number; body: Record<string, unknown> }>((resolve, reject) => {
      const encoded = JSON.stringify({ code: "12345678" });
      const req = request({ hostname: "127.0.0.1", port, path, method: "POST",
        headers: { Host: "127.0.0.1:4278", Origin: origin, "X-DC24H-Stage4-IP": "192.0.2.10",
          "Content-Type": "application/json", "Content-Length": String(Buffer.byteLength(encoded)),
          "X-DC24H-Stage4-Csrf": csrf, Cookie: "__Host-dc24h_stage4_email_pending=" + ticket },
      }, res => {
        const chunks: Buffer[] = [];
        res.on("data", chunk => chunks.push(chunk as Buffer));
        res.on("end", () => resolve({ status: res.statusCode ?? 0,
          body: JSON.parse(Buffer.concat(chunks).toString()) as Record<string, unknown> }));
      });
      req.on("error", reject);
      req.end(encoded);
    });
  try {
    const login = await call("/stage4/v1/login/verify");
    assert.equal(login.status, 503);
    assert.equal(login.body.error, "outcome_unknown");
    const registration = await call("/stage4/v1/register/verify");
    assert.equal(registration.status, 503);
    assert.equal(registration.body.error, "outcome_unknown");
  } finally {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});
