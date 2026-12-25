import assert from "node:assert/strict";
import { createServer, request } from "node:http";
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { databasePublicGateway } from "../server/public-gateway.ts";
import { PublicUpstreamError } from "../server/public-backend.ts";
import type { PublicBackend } from "../server/public-backend.ts";
import type { Stage4Store } from "../server/stage4-store.ts";
import { nativeInitFailure, stage4InitSafeMessage } from "../server/stage4-init-status.ts";

const sessionToken = "a".repeat(64);
const csrf = "b".repeat(64);
const origin = "https://stage4.example.test";
const password = "Correct horse battery staple 9";

test("Owner bootstrap exit 3 stays an inspect-storage failure and is not retried by the message", () => {
  const unknown = nativeInitFailure("dc24h-owner", 3);
  assert.equal(unknown.message, "Owner bootstrap outcome unknown; inspect storage before retrying");
  assert.equal(stage4InitSafeMessage(unknown.message), true);
  assert.equal(nativeInitFailure("dc24h-owner", 1).message, "Native initialization command failed: dc24h-owner");
  assert.equal(stage4InitSafeMessage("Native initialization command failed: dc24h-owner"), false);
});

test("Stage IV reports an unknown password outcome instead of a refusal", async () => {
  const db = {
    session: async (token: string) => token === sessionToken ? {
      token, identity: { id: "7", role: "registered", status: "active", revision: "1" },
    } : null,
    allowed: async () => true,
    isCsrf: (scope: string, token: string, value: string) =>
      scope === "session" ? token === sessionToken && value === csrf : value === csrf,
    csrf: () => csrf,
    revoke: async () => {},
  } as unknown as Stage4Store;
  const backend = {
    change: async () => { throw new PublicUpstreamError(503, "outcome_unknown"); },
    resetPassword: async () => { throw new PublicUpstreamError(503, "outcome_unknown"); },
  } as unknown as PublicBackend;
  const server = createServer(databasePublicGateway({
    db, backend, origin, sendCode: async () => false, sendResetLink: async () => false,
  }));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const port = (server.address() as AddressInfo).port;
  const call = (path: string, body: unknown, headers: Record<string, string>) =>
    new Promise<{ status: number; body: Record<string, unknown>; cookies: string[] }>((resolve, reject) => {
      const encoded = body === undefined ? "" : JSON.stringify(body);
      const req = request({ hostname: "127.0.0.1", port, path, method: body === undefined ? "GET" : "POST",
        headers: { Host: "127.0.0.1:4278", Origin: origin, "X-DC24H-Stage4-IP": "192.0.2.10",
          ...(body === undefined ? {} : { "Content-Type": "application/json",
            "Content-Length": String(Buffer.byteLength(encoded)) }), ...headers },
      }, res => {
        const chunks: Buffer[] = [];
        res.on("data", chunk => chunks.push(chunk as Buffer));
        res.on("end", () => resolve({ status: res.statusCode ?? 0,
          body: JSON.parse(Buffer.concat(chunks).toString()) as Record<string, unknown>,
          cookies: res.headers["set-cookie"] ?? [] }));
      });
      req.on("error", reject);
      req.end(body === undefined ? undefined : encoded);
    });
  try {
    const changed = await call("/stage4/v1/password/change", { password }, {
      Cookie: "__Host-dc24h_stage4_session=" + sessionToken, "X-DC24H-Stage4-Csrf": csrf,
    });
    assert.equal(changed.status, 503);
    assert.equal(changed.body.error, "outcome_unknown");
    const initial = await call("/stage4/v1/challenge", undefined, {});
    assert.equal(initial.status, 200);
    const reset = await call("/stage4/v1/password/reset/confirm", { token: "c".repeat(64), password }, {
      Cookie: initial.cookies[0]!.split(";")[0]!, "X-DC24H-Stage4-Csrf": csrf,
    });
    assert.equal(reset.status, 503);
    assert.equal(reset.body.error, "outcome_unknown");
  } finally {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});
