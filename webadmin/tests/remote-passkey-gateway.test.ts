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
import { remoteSessionLifetimeHeader } from "../src/lib/remote-status.ts";
import { snapshot } from "./fixtures.ts";

test("passkey gateway binds login and enrollment to one-use challenges, password authority, Origin, CSRF, and revocation", async () => {
  const dir = mkdtempSync(join(tmpdir(), "dc24h-passkey-gateway-")); chmodSync(dir, 0o700);
  try {
    initializePasskeyStore(join(dir, "passkeys.json"), "localhost");
    const store = openPasskeyStore(join(dir, "passkeys.json"), "localhost");
    const handle = store.userHandle("7");
    const id = "p".repeat(32);
    store.add({ id, actor: "7", userHandle: handle, publicKey: "q".repeat(60), counter: 0,
      deviceType: "multiDevice", backedUp: false, transports: [], name: "Phone",
      createdAt: 10, lastUsedAt: null, revokedAt: null });
    const ceremonies = {
      beginLogin: async () => ({ challenge: "passkey-challenge", allowCredentials: store.forActor("7").map(c => ({ id: c.id })) }),
      finishLogin: async (_actor: string, challenge: string, response: { valid: boolean; expireBeforeReturn?: boolean },
        _at: number, canRecordUse: () => boolean) => {
        if (response.expireBeforeReturn) now += 61_000;
        return challenge === "passkey-challenge" && response.valid && canRecordUse();
      },
      beginEnrollment: async () => {
        const hold = pausedEnrollment;
        if (hold) { pausedEnrollment = null; hold.entered(); await hold.resume; }
        return { challenge: "enrollment-challenge", rp: { id: "localhost" } };
      },
      finishEnrollment: async (_actor: string, challenge: string, response: { valid: boolean }, at: number,
        authorizedPersist: (persist: () => void) => Promise<boolean>) => {
        if (challenge !== "enrollment-challenge" || !response.valid) return false;
        onEnrollmentVerified?.();
        return authorizedPersist(() => {
          store.add({ id: "z".repeat(32), actor: "7", userHandle: handle, publicKey: "q".repeat(60),
            counter: 0, deviceType: "singleDevice", backedUp: false, transports: [],
            name: "Passkey", createdAt: at, lastUsedAt: null, revokedAt: null });
        });
      },
    } as unknown as PasskeyCeremonies;
    const events: string[] = [], called: string[] = [];
    let now = 100_000;
    let grantsAllowed = true;
    let afterCatalogRead: (() => void) | undefined;
    const gatewayStore = { ...store, forActor(actor: string) {
      const devices = store.forActor(actor);
      afterCatalogRead?.();
      return devices;
    } };
    let onEnrollmentVerified: (() => void) | undefined;
    let pausedAuthorization: { entered: () => void; resume: Promise<void> } | null = null;
    let pausedEnrollment: { entered: () => void; resume: Promise<void> } | null = null;
    let pausedBody: { name: string; entered: () => void; resume: Promise<void> } | null = null;
    const gateway = remoteGateway({ socket: "/private/test.sock", token: "a".repeat(64) }, {
      origin: "https://localhost:8443", now: () => now,
      passkeys: { store: gatewayStore, ceremonies }, strictAudit: true, auditHealthy: () => true,
      audit: (event) => { events.push(event); },
      upstream: async (_cfg, path, method, body) => {
        called.push(method + " " + path);
        if (path === "/api/v1/admin/access") {
          const form = new URLSearchParams(body);
          if (form.get("actor_id") !== "7" || form.get("proof") !== "correct")
            throw Object.assign(Error(), { status: 403 });
          return { maintenance: true, restart_required: true, expires_in: 600,
            actor: { id: "7", role: "owner", status: "active" },
            grant: "b".repeat(64), session: "c".repeat(32), csrf: "d".repeat(64),
            permissions: PERMISSION_KEYS.map(key => ({ key, granted: true,
              implemented: true })),
            routes: ACCESS_ROUTES.map(([verb, target, permission]) => ({
              method: verb, path: target, permission, allowed: true })),
          };
        }
        if (path === "/api/v1/management") {
          const hold = pausedAuthorization;
          if (hold) { pausedAuthorization = null; hold.entered(); await hold.resume; }
          return {
            schema: 2, maintenance: true, restart_required: true,
            areas: ["accounts", "roles", "bans", "configuration", "hub"].map(key => ({
              key, permission: key === "accounts" ? "accounts.manage" : key === "roles" ? "roles.manage" :
                key === "bans" ? "users.ban+blocks.manage" : key === "hub" ? "hub.manage" : "configuration.manage",
              implemented: true, allowed: grantsAllowed,
            })),
          };
        }
        if (path === "/api/v1/status") return snapshot;
        throw Error("unexpected private route");
      },
    });
    const call = async (name: string, method = "GET", data: unknown = {}, extra: Record<string, string> = {}) => {
      const body = method === "POST" ? JSON.stringify(data) : "";
      const headers: Record<string, string> = { host: "localhost", ...method === "POST" ? {
        origin: "https://localhost:8443", "content-type": "application/json",
        "content-length": String(Buffer.byteLength(body)),
      } : {}, ...extra };
      const req = { method, url: "/remote/v1/" + name, headers,
        socket: { remoteAddress: "127.0.0.1" },
        async *[Symbol.asyncIterator]() {
          if (body) {
            const hold = pausedBody;
            if (hold?.name === name) {
              pausedBody = null;
              hold.entered();
              await hold.resume;
            }
            yield Buffer.from(body);
          }
        },
      } as unknown as IncomingMessage;
      const result = { status: 0, body: "", cookies: [] as string[], headers: {} as Record<string, unknown> };
      const res = { writableEnded: false, destroyed: false,
        writeHead(status: number, responseHeaders: Record<string, unknown>) {
          result.status = status;
          result.cookies = responseHeaders["Set-Cookie"] as string[] ?? [];
          result.headers = responseHeaders;
        },
        end(text: string) { result.body = text; },
      } as unknown as ServerResponse;
      await gateway(req, res);
      return result;
    };
    const csrfHeader = (csrf: string, cookie: string) => ({ cookie,
      "x-dc24h-remote-csrf": csrf });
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
    // The peer-session regression legitimately spends another password-proof
    // budget slot. Move to a new rate window only after both old sessions
    // have been proven revoked, before the independent expiry scenarios.
    now += 60_001;

    // A cryptographic verification may finish after its one-time challenge
    // expires. The successful proof must not become a new browser session.
    const expiredStart = await call("challenge");
    const expiredCsrf = JSON.parse(expiredStart.body).csrf as string;
    const expiredOptions = await call("passkey/login/options", "POST", { actor_id: "7", password: "correct" },
      csrfHeader(expiredCsrf, expiredStart.cookies[0]!.split(";")[0]!));
    assert.equal(expiredOptions.status, 200);
    const expiredLogin = await call("passkey/login/finish", "POST", { response: { valid: true, expireBeforeReturn: true } },
      csrfHeader(expiredCsrf, expiredOptions.cookies[0]!.split(";")[0]!));
    assert.equal(expiredLogin.status, 403, "expired WebAuthn proof cannot create a session");
    assert.ok(!expiredLogin.cookies.some(value => value.startsWith("dc24h_remote=")));

    const freshStart = await call("challenge");
    const freshCsrf = JSON.parse(freshStart.body).csrf as string;
    const freshOptions = await call("passkey/login/options", "POST", { actor_id: "7", password: "correct" },
      csrfHeader(freshCsrf, freshStart.cookies[0]!.split(";")[0]!));
    assert.equal(freshOptions.status, 200);
    const freshLogin = await call("passkey/login/finish", "POST", { response: { valid: true } },
      csrfHeader(freshCsrf, freshOptions.cookies[0]!.split(";")[0]!));
    assert.equal(freshLogin.status, 200);
    const freshSession = freshLogin.cookies[0]!.split(";")[0]!;
    const freshSessionCsrf = JSON.parse(freshLogin.body).csrf as string;

    // Let freshness expire during the final C++ check, while the
    // authenticator's enrollment challenge is still valid.
    now += 10_000;
    const staleEnrollment = await call("passkey/enroll/options", "POST", {},
      csrfHeader(freshSessionCsrf, freshSession));
    assert.equal(staleEnrollment.status, 200);
    let enteredCommitCheck!: () => void, releaseCommitCheck!: () => void;
    const commitCheckStarted = new Promise<void>(resolve => { enteredCommitCheck = resolve; });
    const commitCheckRelease = new Promise<void>(resolve => { releaseCommitCheck = resolve; });
    onEnrollmentVerified = () => { pausedAuthorization = { entered: enteredCommitCheck, resume: commitCheckRelease }; };
    const delayedEnrollment = call("passkey/enroll/finish", "POST", { response: { valid: true } },
      csrfHeader(freshSessionCsrf, freshSession));
    await commitCheckStarted;
    now += 51_000;
    releaseCommitCheck();
    assert.equal((await delayedEnrollment).status, 403,
      "stale browser authentication invalidates a verified enrollment before persistence");
    onEnrollmentVerified = undefined;
    assert.equal(store.forActor("7").length, 1, "stale enrollment must not persist a key");

    // A password-authorized passkey re-login must not survive logout of its
    // predecessor while the *final* C++ permission recheck is still pending.
    const raceStart = await call("challenge", "GET", {}, { cookie: freshSession });
    const raceCsrf = JSON.parse(raceStart.body).csrf as string;
    const raceOptions = await call("passkey/login/options", "POST", { actor_id: "7", password: "correct" },
      csrfHeader(raceCsrf, raceStart.cookies[0]!.split(";")[0]! + "; " + freshSession));
    assert.equal(raceOptions.status, 200);
    let signalAuthorization!: () => void;
    let resumeAuthorization!: () => void;
    const enteredAuthorization = new Promise<void>(resolve => { signalAuthorization = resolve; });
    const authorizationGate = new Promise<void>(resolve => { resumeAuthorization = resolve; });
    pausedAuthorization = { entered: signalAuthorization, resume: authorizationGate };
    const lateFinish = call("passkey/login/finish", "POST", { response: { valid: true } },
      csrfHeader(raceCsrf, raceOptions.cookies[0]!.split(";")[0]! + "; " + freshSession));
    await enteredAuthorization;
    assert.equal((await call("logout", "POST", {}, csrfHeader(freshSessionCsrf, freshSession))).status, 200);
    resumeAuthorization();
    const refused = await lateFinish;
    assert.equal(refused.status, 403, "logout during the final permission check must cancel passkey login");
    assert.ok(!refused.cookies.some(value => value.startsWith("dc24h_remote=")),
      "a revoked predecessor must never mint a replacement cookie");

    // Enrollment option generation can also await an HSM/storage worker.
    // Logout during that wait must not mint a usable stale ceremony.
    const nextStart = await call("challenge");
    const nextCsrf = JSON.parse(nextStart.body).csrf as string;
    const nextOptions = await call("passkey/login/options", "POST", { actor_id: "7", password: "correct" },
      csrfHeader(nextCsrf, nextStart.cookies[0]!.split(";")[0]!));
    assert.equal(nextOptions.status, 200);
    const nextLogin = await call("passkey/login/finish", "POST", { response: { valid: true } },
      csrfHeader(nextCsrf, nextOptions.cookies[0]!.split(";")[0]!));
    assert.equal(nextLogin.status, 200);
    const nextSession = nextLogin.cookies[0]!.split(";")[0]!;
    const nextSessionCsrf = JSON.parse(nextLogin.body).csrf as string;
    const beforeLogout = await call("challenge", "GET", {}, { cookie: nextSession });
    let signalEnrollment!: () => void;
    let resumeEnrollment!: () => void;
    const enteredEnrollment = new Promise<void>(resolve => { signalEnrollment = resolve; });
    const enrollmentGate = new Promise<void>(resolve => { resumeEnrollment = resolve; });
    pausedEnrollment = { entered: signalEnrollment, resume: enrollmentGate };
    const lateOptions = call("passkey/enroll/options", "POST", {}, csrfHeader(nextSessionCsrf, nextSession));
    await enteredEnrollment;
    assert.equal((await call("logout", "POST", {}, csrfHeader(nextSessionCsrf, nextSession))).status, 200);
    resumeEnrollment();
    assert.equal((await lateOptions).status, 403,
      "logout during ceremony generation must not expose enrollment options");
    const callsBefore = called.length;
    const lateLoginOptions = await call("passkey/login/options", "POST", { actor_id: "7", password: "correct" },
      csrfHeader(JSON.parse(beforeLogout.body).csrf as string, beforeLogout.cookies[0]!.split(";")[0]!));
    assert.equal(lateLoginOptions.status, 403, "a challenge issued before logout must not start a new passkey login");
    assert.equal(called.length, callsBefore, "the stale challenge must not reach C++ password verification");

    // A wall-clock reversal must invalidate a password-authorized pending
    // WebAuthn assertion instead of prolonging the challenge lifetime.
    const clockStart = await call("challenge");
    const clockCsrf = JSON.parse(clockStart.body).csrf as string;
    const clockOptions = await call("passkey/login/options", "POST", { actor_id: "7", password: "correct" },
      csrfHeader(clockCsrf, clockStart.cookies[0]!.split(";")[0]!));
    assert.equal(clockOptions.status, 200);
    now -= 2_000;
    const clockFinish = await call("passkey/login/finish", "POST", { response: { valid: true } },
      csrfHeader(clockCsrf, clockOptions.cookies[0]!.split(";")[0]!));
    assert.equal(clockFinish.status, 403, "old WebAuthn challenge must be rejected after clock rollback");
    assert.ok(!clockFinish.cookies.some(value => value.startsWith("dc24h_remote=")));

    // A grant revocation can occur while a request body trickles in. A
    // previously authorized rename/revoke must not mutate passkeys after the
    // C++ authority withdraws permissions, even without a second tab polling.
    for (const mutation of ["passkey/device/rename", "passkey/device/revoke"]) {
      now += 61_000; // independent rate-limit window for each browser login
      const start = await call("challenge");
      const csrf = JSON.parse(start.body).csrf as string;
      const options = await call("passkey/login/options", "POST", { actor_id: "7", password: "correct" },
        csrfHeader(csrf, start.cookies[0]!.split(";")[0]!));
      assert.equal(options.status, 200);
      const login = await call("passkey/login/finish", "POST", { response: { valid: true } },
        csrfHeader(csrf, options.cookies[0]!.split(";")[0]!));
      assert.equal(login.status, 200);
      const sessionCookie = login.cookies[0]!.split(";")[0]!;
      const sessionCsrf = JSON.parse(login.body).csrf as string;

      let entered!: () => void, resume!: () => void;
      const enteredBody = new Promise<void>(resolve => { entered = resolve; });
      const releasedBody = new Promise<void>(resolve => { resume = resolve; });
      pausedBody = { name: mutation, entered, resume: releasedBody };
      const survivingId = "z".repeat(32);
      const pending = call(mutation, "POST", mutation.endsWith("rename") ?
        { id: survivingId, name: "Unauthorized rename" } : { id: survivingId },
        csrfHeader(sessionCsrf, sessionCookie));
      await enteredBody;
      grantsAllowed = false;
      resume();
      assert.equal((await pending).status, 403,
        "C++ grant revoked during the request body must prevent the credential mutation");
      assert.equal(store.get("7", survivingId)?.name, "Passkey");
      assert.equal(store.get("7", survivingId)?.revokedAt, null);
      assert.equal((await call("session", "GET", {}, { cookie: sessionCookie })).status, 401,
        "the denied mutation must invalidate its browser session");
      grantsAllowed = true;
    }

    // Two legitimate same-cookie device requests can overlap. If revocation
    // wins while a rename's body is still in flight, the stale rename must
    // not resurrect the removed key or create a fresh browser cookie.
    now += 61_000;
    const concurrentStart = await call("challenge");
    const concurrentCsrf = JSON.parse(concurrentStart.body).csrf as string;
    const concurrentOptions = await call("passkey/login/options", "POST",
      { actor_id: "7", password: "correct" },
      csrfHeader(concurrentCsrf, concurrentStart.cookies[0]!.split(";")[0]!));
    assert.equal(concurrentOptions.status, 200);
    const concurrentLogin = await call("passkey/login/finish", "POST", { response: { valid: true } },
      csrfHeader(concurrentCsrf, concurrentOptions.cookies[0]!.split(";")[0]!));
    assert.equal(concurrentLogin.status, 200);
    const concurrentCookie = concurrentLogin.cookies[0]!.split(";")[0]!;
    const concurrentSessionCsrf = JSON.parse(concurrentLogin.body).csrf as string;
    let renameEntered!: () => void, releaseRename!: () => void;
    const renameBodyStarted = new Promise<void>(resolve => { renameEntered = resolve; });
    const renameBodyReleased = new Promise<void>(resolve => { releaseRename = resolve; });
    pausedBody = { name: "passkey/device/rename", entered: renameEntered, resume: renameBodyReleased };
    const delayedRename = call("passkey/device/rename", "POST",
      { id: "z".repeat(32), name: "Should not survive" },
      csrfHeader(concurrentSessionCsrf, concurrentCookie));
    await renameBodyStarted;
    assert.equal((await call("passkey/device/revoke", "POST", { id: "z".repeat(32) },
      csrfHeader(concurrentSessionCsrf, concurrentCookie))).status, 200);
    releaseRename();
    const deniedRename = await delayedRename;
    assert.equal(deniedRename.status, 403, "revocation wins over an in-flight rename");
    assert.ok(!deniedRename.cookies.some(value => value.startsWith("dc24h_remote=")));
    assert.equal(store.forActor("7").length, 0, "revoked device cannot be recreated by stale mutation");

    now += 61_000;
    store.add({ id: "y".repeat(32), actor: "7", userHandle: handle, publicKey: "q".repeat(60), counter: 0,
      deviceType: "multiDevice", backedUp: false, transports: [], name: "Replacement",
      createdAt: now, lastUsedAt: null, revokedAt: null });
    const newChallenge = await call("challenge");
    const newCsrf = JSON.parse(newChallenge.body).csrf as string;
    const newOptions = await call("passkey/login/options", "POST", { actor_id: "7", password: "correct" },
      csrfHeader(newCsrf, newChallenge.cookies[0]!.split(";")[0]!));
    assert.equal(newOptions.status, 200);
    const newLogin = await call("passkey/login/finish", "POST", { response: { valid: true } },
      csrfHeader(newCsrf, newOptions.cookies[0]!.split(";")[0]!));
    assert.equal(newLogin.status, 200);
    const newCookie = newLogin.cookies[0]!.split(";")[0]!;
    afterCatalogRead = () => { now += 120_000; };
    const expiredDevices = await call("passkey/devices", "GET", {}, { cookie: newCookie });
    assert.equal(expiredDevices.status, 401);
    assert.deepEqual(JSON.parse(expiredDevices.body), { error: "unauthorized" });
    assert.equal(expiredDevices.headers[remoteSessionLifetimeHeader], undefined);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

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
