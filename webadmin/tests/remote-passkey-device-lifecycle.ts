import assert from "node:assert/strict";
import { openPasskeyStore } from "../server/remote-passkeys.ts";
import { remoteSessionLifetimeHeader } from "../src/lib/remote-status.ts";

export async function verifyPasskeyDeviceLifecycle({ call, csrfHeader, store, id, events, called }: {
  call: (name: string, method?: string, data?: unknown, extra?: Record<string, string>) =>
    Promise<{ status: number; body: string; cookies: string[]; headers: Record<string, unknown> }>;
  csrfHeader: (csrf: string, cookie: string) => Record<string, string>;
  store: ReturnType<typeof openPasskeyStore>;
  id: string;
  events: string[];
  called: string[];
}) {
  const start = await call("challenge");
  const init = start.cookies[0]!.split(";")[0]!;
  const csrf = JSON.parse(start.body).csrf as string;
  assert.equal((await call("passkey/login/options", "POST", { actor_id: "7", password: "correct" },
    { cookie: init })).status, 403, "missing challenge header");
  assert.equal((await call("passkey/login/options", "POST", { actor_id: "7", password: "correct" },
    csrfHeader(csrf, init))).status, 403, "challenge consumed even when malformed");
  const challenge = await call("challenge");
  const csrf2 = JSON.parse(challenge.body).csrf as string;
  const options = await call("passkey/login/options", "POST", { actor_id: "7", password: "correct" },
    csrfHeader(csrf2, challenge.cookies[0]!.split(";")[0]!));
  assert.equal(options.status, 200);
  assert.equal(JSON.parse(options.body).challenge, "passkey-challenge");
  const pendingCookie = options.cookies[0]!.split(";")[0]!;
  assert.equal((await call("passkey/login/finish", "POST", { response: { valid: false } },
    csrfHeader(csrf2, pendingCookie))).status, 403);
  assert.equal((await call("passkey/login/finish", "POST", { response: { valid: true } },
    csrfHeader(csrf2, pendingCookie))).status, 403, "replayed finish refused");
  const next = await call("challenge");
  const csrf3 = JSON.parse(next.body).csrf as string;
  const second = await call("passkey/login/options", "POST", { actor_id: "7", password: "correct" },
    csrfHeader(csrf3, next.cookies[0]!.split(";")[0]!));
  const pending2 = second.cookies[0]!.split(";")[0]!;
  assert.equal((await call("passkey/login/finish", "POST", { response: { valid: true } },
    csrfHeader(csrf3, pending2.replace("passkey=", "passkey=bad")))).status, 403);
  const thirdStart = await call("challenge");
  const csrf4 = JSON.parse(thirdStart.body).csrf as string;
  const third = await call("passkey/login/options", "POST", { actor_id: "7", password: "correct" },
    csrfHeader(csrf4, thirdStart.cookies[0]!.split(";")[0]!));
  const approved = await call("passkey/login/finish", "POST", { response: { valid: true } },
    csrfHeader(csrf4, third.cookies[0]!.split(";")[0]!));
  assert.equal(approved.status, 200);
  assert.ok(events.includes("passkey_login_ok"));
  const sessionCookie = approved.cookies[0]!.split(";")[0]!;
  const sessionCsrf = JSON.parse(approved.body).csrf as string;
  const devices = await call("passkey/devices", "GET", {}, { cookie: sessionCookie });
  assert.equal(devices.status, 200);
  assert.equal(devices.headers[remoteSessionLifetimeHeader], "120000");
  assert.equal((await call("passkey/enroll/options", "POST", {}, { cookie: sessionCookie })).status, 403);
  const enroll = await call("passkey/enroll/options", "POST", {}, csrfHeader(sessionCsrf, sessionCookie));
  assert.equal(enroll.status, 200);
  const enrolled = await call("passkey/enroll/finish", "POST", { response: { valid: true } },
    csrfHeader(sessionCsrf, sessionCookie));
  assert.equal(enrolled.status, 200);
  assert.ok(enrolled.cookies[0]?.includes("HttpOnly; Secure; SameSite=Strict"));
  const rotatedCookie = enrolled.cookies[0]!.split(";")[0]!;
  const rotatedCsrf = JSON.parse(enrolled.body).csrf as string;
  assert.notEqual(rotatedCookie, sessionCookie);
  assert.notEqual(rotatedCsrf, sessionCsrf);
  assert.equal((await call("session", "GET", {}, { cookie: sessionCookie })).status, 401,
    "enrollment must revoke the earlier session cookie");
  assert.equal((await call("session", "GET", {}, { cookie: rotatedCookie })).status, 200);
  assert.equal(store.forActor("7").length, 2);
  assert.equal((await call("passkey/enroll/finish", "POST", { response: { valid: true } },
    csrfHeader(rotatedCsrf, rotatedCookie))).status, 403);
  const rename = await call("passkey/device/rename", "POST", { id, name: "Renamed device" },
    csrfHeader(rotatedCsrf, rotatedCookie));
  assert.equal(rename.status, 200);
  const renamedCookie = rename.cookies[0]!.split(";")[0]!;
  const renamedCsrf = JSON.parse(rename.body).csrf as string;
  assert.notEqual(renamedCookie, rotatedCookie, "privileged rename must rotate the session identifier");
  assert.notEqual(renamedCsrf, rotatedCsrf, "privileged rename must rotate CSRF");
  assert.equal((await call("session", "GET", {}, { cookie: rotatedCookie })).status, 401);
  assert.equal((await call("session", "GET", {}, { cookie: renamedCookie })).status, 200);
  assert.equal((await call("passkey/device/rename", "POST", { id, name: "Stale request" },
    csrfHeader(rotatedCsrf, rotatedCookie))).status, 401);
  assert.equal(store.get("7", id)?.name, "Renamed device");
  assert.equal((await call("passkey/device/rename", "POST", { id, name: "Stale CSRF" },
    csrfHeader(rotatedCsrf, renamedCookie))).status, 403,
  "the new session must not accept the predecessor's CSRF token");
  assert.equal((await call("passkey/device/rename", "POST", { id, name: "Cross-origin" },
    { ...csrfHeader(renamedCsrf, renamedCookie), origin: "https://evil.example" })).status, 403,
  "a correct CSRF token does not override an incorrect Origin");
  const anotherHandle = store.userHandle("8"), anotherId = "x".repeat(32);
  store.add({ id: anotherId, actor: "8", userHandle: anotherHandle, publicKey: "q".repeat(60),
    counter: 0, deviceType: "multiDevice", backedUp: false, transports: [], name: "Other Owner",
    createdAt: 10, lastUsedAt: null, revokedAt: null });
  assert.equal((await call("passkey/device/rename", "POST", { id: anotherId, name: "Hijacked" },
    csrfHeader(renamedCsrf, renamedCookie))).status, 403, "cross-account rename refused");
  assert.equal((await call("passkey/device/revoke", "POST", { id: anotherId },
    csrfHeader(renamedCsrf, renamedCookie))).status, 403, "cross-account revocation refused");
  assert.equal(store.get("8", anotherId)?.name, "Other Owner");

  // A second independently signed-in browser session for the same actor
  // must also lose authority when either device is revoked. Store epochs
  // protect every session, not only the cookie that performed the mutation.
  const peerStart = await call("challenge");
  const peerCsrf = JSON.parse(peerStart.body).csrf as string;
  const peerOptions = await call("passkey/login/options", "POST",
    { actor_id: "7", password: "correct" },
    csrfHeader(peerCsrf, peerStart.cookies[0]!.split(";")[0]!));
  assert.equal(peerOptions.status, 200);
  const peerLogin = await call("passkey/login/finish", "POST", { response: { valid: true } },
    csrfHeader(peerCsrf, peerOptions.cookies[0]!.split(";")[0]!));
  assert.equal(peerLogin.status, 200);
  const peerCookie = peerLogin.cookies[0]!.split(";")[0]!;
  assert.notEqual(peerCookie, renamedCookie);
  assert.equal((await call("session", "GET", {}, { cookie: peerCookie })).status, 200);
  assert.equal((await call("passkey/device/revoke", "POST", { id },
    csrfHeader(renamedCsrf, renamedCookie))).status, 200);
  assert.equal(store.epoch("7"), 1);
  assert.equal((await call("session", "GET", {}, { cookie: renamedCookie })).status, 401);
  assert.equal((await call("session", "GET", {}, { cookie: peerCookie })).status, 401,
    "passkey revocation must terminate every session for the actor");
  assert.equal(store.forActor("7").length, 1);
  assert.ok(called.includes("POST /api/v1/admin/access"));
  assert.ok(events.includes("passkey_revoke_intent") && events.includes("passkey_revoked"));
}
