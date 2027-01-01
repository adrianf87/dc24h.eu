import assert from "node:assert/strict";
import { test } from "node:test";
import type { IncomingMessage, ServerResponse } from "node:http";
import { mkdtempSync, chmodSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { remoteGateway } from "../server/remote-gateway.ts";
import { initializePasskeyStore, openPasskeyStore } from "../server/remote-passkeys.ts";
import type { PasskeyCeremonies } from "../server/remote-webauthn.ts";
import { ACCESS_ROUTES } from "../src/lib/access.ts";
import { PERMISSION_KEYS } from "../src/lib/roles.ts";

test("a passkey persisted before audit failure revokes every older actor session despite HTTP refusal", async () => {
  const dir = mkdtempSync(join(tmpdir(), "dc24h-enroll-audit-race-")); chmodSync(dir, 0o700);
  try {
    const path = join(dir, "passkeys.json");
    initializePasskeyStore(path, "localhost");
    const store = openPasskeyStore(path, "localhost");
    let rejectCompletionAudit = true;
    let throwAfterWrite = false, nextDevice = 0;
    const ceremonies = {
      beginEnrollment: async () => ({ challenge: "enroll-audit-challenge" }),
      finishEnrollment: async (actor: string, challenge: string, _response: unknown, now: number,
        authorizedPersist: (persist: () => void) => Promise<boolean>) => {
        if (challenge !== "enroll-audit-challenge") return false;
        return authorizedPersist(() => {
          store.add({ actor, id: (++nextDevice === 1 ? "x" : "y").repeat(32), userHandle: store.userHandle(actor),
            publicKey: "q".repeat(60), counter: 0, deviceType: "singleDevice", backedUp: false,
            transports: [], name: "Device", createdAt: now, lastUsedAt: null, revokedAt: null });
          if (throwAfterWrite) throw new Error("completion failed after persistent credential write");
        });
      },
    } as unknown as PasskeyCeremonies;
    const gateway = remoteGateway({ socket: "/private/test.sock", token: "a".repeat(64) }, {
      origin: "https://localhost:8443", now: () => 100_000,
      mfaVerify: () => true, passkeys: { store, ceremonies },
      strictAudit: true, auditHealthy: () => true,
      audit: event => {
        if (event === "passkey_enrolled" && rejectCompletionAudit) {
          rejectCompletionAudit = false;
          throw new Error("durable audit sink failed after catalog persistence");
        }
      },
      upstream: async (_cfg, route, method, body) => {
        if (route === "/api/v1/admin/access" && method === "POST") {
          assert.equal(new URLSearchParams(body).get("actor_id"), "7");
          return { maintenance: true, restart_required: true, expires_in: 600,
            actor: { id: "7", role: "owner", status: "active" },
            grant: "b".repeat(64), session: "c".repeat(32), csrf: "d".repeat(64),
            permissions: PERMISSION_KEYS.map(key => ({ key, granted: true,
              implemented: true })),
            routes: ACCESS_ROUTES.map(([verb, path, permission]) => ({
              method: verb, path, permission, allowed: true })),
          };
        }
        if (route === "/api/v1/management") return {
          schema: 2, maintenance: true, restart_required: true,
          areas: ["accounts", "roles", "bans", "configuration", "hub"].map(key => ({
            key, permission: key === "accounts" ? "accounts.manage" : key === "roles" ? "roles.manage" :
              key === "bans" ? "users.ban+blocks.manage" : key === "hub" ? "hub.manage" : "configuration.manage",
            implemented: true, allowed: true,
          })),
        };
        throw Error("unexpected upstream call");
      },
    });
    const call = async (route: string, data?: unknown, cookie = "", csrf = "") => {
      const post = data !== undefined, body = post ? JSON.stringify(data) : "";
      const headers: Record<string, string> = { host: "localhost", ...(cookie ? { cookie } : {}),
        ...(csrf ? { "x-dc24h-remote-csrf": csrf } : {}),
        ...(post ? { origin: "https://localhost:8443", "content-type": "application/json",
          "content-length": String(Buffer.byteLength(body)) } : {}),
      };
      const req = { url: "/remote/v1/" + route, method: post ? "POST" : "GET", headers,
        socket: { remoteAddress: "127.0.0.1" },
        async *[Symbol.asyncIterator]() { if (body) yield Buffer.from(body); },
      } as unknown as IncomingMessage;
      const result = { status: 0, body: "", cookies: [] as string[] };
      const res = { writableEnded: false, destroyed: false,
        writeHead(status: number, responseHeaders: Record<string, unknown>) {
          result.status = status;
          result.cookies = responseHeaders["Set-Cookie"] as string[] ?? [];
        },
        end(text: string) { result.body = text; },
      } as unknown as ServerResponse;
      await gateway(req, res);
      return result;
    };
    const login = async () => {
      const challenge = await call("challenge");
      const init = challenge.cookies[0]!.split(";")[0]!;
      const csrf = JSON.parse(challenge.body).csrf as string;
      const authorized = await call("login", { actor_id: "7", password: "correct", otp: "123456" }, init, csrf);
      assert.equal(authorized.status, 200);
      return { cookie: authorized.cookies[0]!.split(";")[0]!, csrf: JSON.parse(authorized.body).csrf as string };
    };
    const first = await login(), second = await login();
    assert.equal((await call("session", undefined, first.cookie)).status, 200);
    assert.equal((await call("session", undefined, second.cookie)).status, 200);
    assert.equal((await call("passkey/enroll/options", {}, first.cookie, first.csrf)).status, 200);
    const rejected = await call("passkey/enroll/finish", { response: { valid: true } }, first.cookie, first.csrf);
    assert.equal(rejected.status, 403, "audit failure after persistence must not report successful enrollment");
    assert.ok(!rejected.cookies.some(value => value.startsWith("dc24h_remote=")));
    assert.equal(store.forActor("7").length, 1, "the credential was already durably persisted");
    assert.equal((await call("session", undefined, first.cookie)).status, 401);
    assert.equal((await call("session", undefined, second.cookie)).status, 401,
      "a second browser must not retain pre-enrollment authority after the audit failure");
    // Now the ceremony itself throws after the durable write, before it can
    // return true. The earlier 'persisted' boolean never becomes true; detect
    // the changed catalog and revoke both session cookies nonetheless.
    throwAfterWrite = true;
    const third = await login(), fourth = await login();
    assert.equal((await call("passkey/enroll/options", {}, third.cookie, third.csrf)).status, 200);
    assert.equal((await call("passkey/enroll/finish", { response: { valid: true } },
      third.cookie, third.csrf)).status, 403);
    assert.equal(store.forActor("7").length, 2, "second durable add happened before the injected exception");
    assert.equal((await call("session", undefined, third.cookie)).status, 401);
    assert.equal((await call("session", undefined, fourth.cookie)).status, 401,
      "a post-write verifier exception may not preserve a sibling's stale authority");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
