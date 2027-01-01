import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer, request } from "node:http";
import { setTimeout as delay } from "node:timers/promises";
import { join } from "node:path";
import test from "node:test";
import mariadb from "mariadb";
import { publicBackend, PublicUpstreamError } from "../server/public-backend.ts";
import { databasePublicGateway } from "../server/public-gateway.ts";
import { approvedStage4Origin } from "../server/stage4-apache-site.ts";
import { openStage4Store, registrationTermsVersion, stage4SessionDigest } from "../server/stage4-store.ts";
import type { RuntimeConfiguration } from "../server/stage4-store.ts";

test("disposable C++/MariaDB authorization and mock SMTP through the gateway", async () => {
  const apiDir = process.env.STAGE4_FIXTURE_API_DIR;
  const origin = approvedStage4Origin(process.env.STAGE4_FIXTURE_PORT ?? "");
  const adminEmail = process.env.STAGE4_FIXTURE_ADMIN_EMAIL;
  assert(origin);
  assert(adminEmail);
  assert(apiDir);
  const state = "/etc/dc24h/stage4-test";
  const settings = JSON.parse(readFileSync(join(state, "stage4-runtime.json"), "utf8")) as RuntimeConfiguration;
  assert.equal(settings.environment, "test");
  const adminPassword = readFileSync(0, "utf8");
  assert(/^[a-f0-9]{48}$/.test(adminPassword), "Missing Stage IV fixture password on standard input");
  const nextPassword = "Updated Cpp passphrase 456!";
  const backend = publicBackend({ socket: join(apiDir, "auth.sock"),
    token: readFileSync(join(state, "api.token"), "utf8") });
  const root = await mariadb.createConnection({ user: "root", database: settings.database, socketPath: settings.socketPath });
  const app = await mariadb.createConnection(settings);
  let time = Date.now();
  const db = openStage4Store(settings, () => time);
  const messages: Array<{ email: string; code: string }> = [];
  const resetLinks: Array<{ email: string; link: string }> = [];
  let smtpWorks = true;
  const server = createServer(databasePublicGateway({ db, backend, origin, now: () => time,
    sendCode: async (email, code) => {
      if (!smtpWorks) return false;
      assert.match(code, /^\d{8}$/);
      messages.push({ email, code });
      return true;
    },
    sendResetLink: async (email, link) => {
      resetLinks.push({ email, link });
      return smtpWorks;
    },
  }));
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert(address && typeof address !== "string");
  const port = address.port;
  function browser(ip: string) {
    const cookies = new Map<string, string>();
    let csrf = "";
    const fetchApi = async (path: string, data?: object, useCsrf = true) => {
      const text = data ? JSON.stringify(data) : null;
      const response = await new Promise<{ status: number; cookies: string[]; json: Record<string, unknown> }>(
        (resolve, reject) => {
          const connection = request({ hostname: "127.0.0.1", port, path: "/stage4/v1/" + path,
            method: text ? "POST" : "GET", headers: {
              host: "127.0.0.1:4278", origin,
              "x-dc24h-stage4-ip": ip, cookie: [...cookies].map(([k, v]) => k + "=" + v).join("; "),
              ...(text ? { "content-type": "application/json", "content-length": Buffer.byteLength(text),
                ...(useCsrf ? { "x-dc24h-stage4-csrf": csrf } : {}) } : {}),
            },
          }, incoming => {
            const chunks: Buffer[] = [];
            incoming.on("data", part => chunks.push(part as Buffer));
            incoming.on("error", reject);
            incoming.on("end", () => {
              try {
                resolve({ status: incoming.statusCode!, cookies: incoming.headers["set-cookie"] ?? [],
                  json: JSON.parse(Buffer.concat(chunks).toString()) as Record<string, unknown> });
              } catch (error) { reject(error); }
            });
          });
          connection.on("error", reject);
          connection.end(text);
        });
      const { json } = response;
      for (const item of response.cookies) {
        const [name, value] = item.split(";")[0]!.split("=");
        const attributes = item.split(";").slice(1).map(attribute => attribute.trim().toLowerCase());
        assert(attributes.includes("secure") && attributes.includes("httponly") &&
          attributes.includes("samesite=strict") && attributes.includes("path=/"));
        assert(!attributes.some(attribute => attribute.startsWith("domain=")));
        if (value) cookies.set(name!, value);
        else cookies.delete(name!);
      }
      if (typeof json.csrf === "string") csrf = json.csrf;
      return { status: response.status, json };
    };
    const send = async (path: string, data: object) => {
      assert.equal((await fetchApi("challenge")).status, 200);
      return fetchApi(path, data);
    };
    return { request: fetchApi, send, cookies };
  }
  try {
    await db.check();
    await assert.rejects(mariadb.createConnection({ ...settings, password: "incorrect fixture password" }));
    await assert.rejects(app.query("SELECT verifier FROM dc24h_account_credentials"));
    await assert.rejects(app.query("SELECT cid FROM dc24h_account_identities"));
    await assert.rejects(app.query("UPDATE dc24h_accounts SET role='owner'"));
    await assert.rejects(app.query("CREATE TABLE forbidden (id INT)"));
    const owner = browser("192.0.2.10");
    const login = { username: "Owner", password: adminPassword };
    const ownerBegin = () => owner.send("login/send", login);
    const count = async (sql: string) => Number((await root.query(sql) as { n: bigint }[])[0]!.n);
    assert.equal(await count("SELECT COUNT(*) n FROM dc24h_accounts WHERE role='owner' AND status='disabled'"), 1);
    assert.equal((await owner.send("login/send", { ...login, password: "Incorrect fixture password" })).status, 403);
    assert.equal(messages.length, 0);
    assert.equal((await owner.send("login/send", { ...login, username: "a' OR 1=1" })).status, 400);
    smtpWorks = false;
    assert.equal((await ownerBegin()).status, 403);
    assert.equal(await count("SELECT COUNT(*) n FROM dc24h_challenges"), 0);
    smtpWorks = true;
    // Shared hub enrollment can activate the account before the first WebAdmin code.
    await root.execute("UPDATE dc24h_accounts SET status='active',revision=revision+1 WHERE name='Owner'");
    assert.equal(await count("SELECT COUNT(*) n FROM dc24h_emails WHERE verified_at IS NULL"), 1);
    assert.equal((await ownerBegin()).status, 200);
    assert.equal(messages.at(-1)?.email, adminEmail);
    assert.equal((await owner.request("session")).status, 401);
    assert.equal((await owner.request("tls/renewal")).status, 401);
    const initialCode = messages.at(-1)!.code;
    const wrong = initialCode === "00000000" ? "99999999" : "00000000";
    assert.equal((await owner.request("login/verify", { code: initialCode }, false)).status, 403);
    assert.equal((await owner.request("login/verify", { code: wrong })).status, 403);
    assert.equal(await count("SELECT COUNT(*) n FROM dc24h_challenges WHERE attempts=1"), 1);
    assert.equal(await count("SELECT COUNT(*) n FROM dc24h_challenges WHERE HEX(code_mac) REGEXP '^[0-9A-F]{64}$'"), 1);
    const pendingCookie = owner.cookies.get("__Host-dc24h_stage4_email_pending");
    const enrollment = await owner.request("login/verify", { code: initialCode });
    assert.equal(enrollment.status, 200);
    assert.equal(enrollment.json.role, "owner");
    assert.equal(enrollment.json.expires_in, 1800);
    const sessionCookie = owner.cookies.get("__Host-dc24h_stage4_session");
    assert(pendingCookie && sessionCookie && pendingCookie !== sessionCookie);
    assert(!owner.cookies.has("__Host-dc24h_stage4_email_pending"));
    assert.equal((await owner.request("summary")).status, 200);
    assert.equal(await count("SELECT COUNT(*) n FROM dc24h_emails WHERE verified_at IS NOT NULL"), 1);
    assert.equal((await owner.request("login/verify", { code: initialCode })).status, 403);
    const upstream = (status: number, code: string) => (error: unknown) =>
      error instanceof PublicUpstreamError && error.status === status && error.code === code;
    const tlsChange = { enabled: true };
    assert.equal((await owner.request("tls/renewal", tlsChange, false)).status, 403);
    assert.equal((await owner.request("tls/renewal", { ...tlsChange, unit: "apache2.service" })).status, 400);
    await assert.rejects(backend.tlsRenewal("status", "0".repeat(64)), upstream(401, "unauthorized"));

    const accountSession = stage4SessionDigest(sessionCookie);
    await root.execute("UPDATE dc24h_sessions SET issued_at=? WHERE token=UNHEX(?)", [time - 301_000, accountSession]);

    const administrative = (operation: string, values: object = {}, useCsrf = true) =>
      owner.request("admin", { operation, ...values }, useCsrf);
    assert.equal((await administrative("accounts.list", { after: "0" }, false)).status, 403);
    assert.equal((await administrative("accounts.list", { after: "0", actor_id: "1" })).status, 400);
    assert.equal((await administrative("hub.restart")).status, 400);
    assert.equal((await administrative("management")).status, 200);
    assert.equal((await administrative("admin")).status, 200);
    assert.equal((await administrative("accounts.staff", { after: "0" })).status, 200);
    assert.equal((await administrative("accounts.list", { after: "0" })).status, 200);
    const auditCount = "SELECT COUNT(*) n FROM dc24h_audit_events";
    const auditBefore = await count(auditCount);
    assert.equal((await administrative("accounts.create", {
      name: "RefusedFixture", password: "A disposable fixture password 52!",
    }, false)).status, 403);
    assert.equal((await administrative("audit.list", { after: "0" }, false)).status, 403);
    assert.equal(await count("SELECT COUNT(*) n FROM dc24h_accounts WHERE name='RefusedFixture'"), 0);
    assert.equal(await count(auditCount), auditBefore);
    const created = await administrative("accounts.create", {
      name: "ManagedFixture", password: "Managed fixture password 42!",
    });
    assert.equal(created.status, 200);
    const createdAccount = (created.json.data as { account: { id: string; revision: string; status: string } }).account;
    assert.equal(createdAccount.status, "disabled");
    const target = { id: createdAccount.id, revision: createdAccount.revision };
    assert.equal((await administrative("accounts.detail", { id: target.id })).status, 200);
    const activated = await administrative("accounts.activate", target);
    assert.equal(activated.status, 200);
    assert.equal((await administrative("accounts.disable", target)).status, 409);
    const changed = await administrative("accounts.role", {
      ...target, revision: (activated.json.data as { account: typeof createdAccount }).account.revision,
      role: "moderator",
    });
    assert.equal(changed.status, 200);
    const revision = (changed.json.data as { account: typeof createdAccount }).account.revision;
    assert.equal((await administrative("accounts.reset", { ...target, revision,
      password: "Reset fixture password 37!" })).status, 200);

    assert.equal((await administrative("bans.list", { after: "0", state: "all" })).status, 200);
    const ban = await administrative("bans.create", { kind: "cid",
      subject: "K" + "A".repeat(38), reason: "A disposable fixture ban", expiry: "permanent" });
    assert.equal(ban.status, 200);
    const banTarget = (ban.json.data as { ban: { id: string; revision: string } }).ban;
    assert.equal((await administrative("bans.revoke", { id: banTarget.id, revision: banTarget.revision })).status, 200);

    const reason = '"'.repeat(256);
    const entries = JSON.stringify(Array.from({ length: 5 }, (_, i) => ({
      kind: "cid", subject: String.fromCharCode(75 + i) + "A".repeat(38), reason, expiry: "duration:3600",
    })));
    const preview = await administrative("bans.batch.preview", { entries });
    assert.equal(preview.status, 200);
    assert.deepEqual((preview.json.data as { rows: { state: string }[] }).rows.map(row => row.state), Array(5).fill("ready"));
    const operation_id = "956adaf2-d9a0-4a46-8062-9da7f5e725f7";
    const batch = await administrative("bans.batch", { entries, operation_id });
    assert.equal(batch.status, 200);
    const bans = (batch.json.data as { bans: { reason: string }[] }).bans;
    assert.deepEqual(bans.map(row => row.reason), Array(5).fill(reason));
    const receipt = await administrative("bans.batch.result", { operation_id });
    assert.equal(receipt.status, 200);
    assert.deepEqual((receipt.json.data as { bans: unknown[] }).bans, bans);

    const audit = await administrative("audit.list", { after: "0" });
    assert.equal(audit.status, 200);
    const events = (audit.json.data as { events: { action: string }[] }).events;
    for (const action of ["accounts.create", "accounts.activate", "accounts.role", "accounts.reset", "bans.create", "bans.revoke"])
      assert(events.some(event => event.action === action));

    assert.equal((await administrative("session.idle.set", { seconds: "60" }, false)).status, 403);
    assert.equal((await administrative("session.idle.set", { seconds: "0" })).status, 400);
    assert.deepEqual((await administrative("session.idle.get")).json.data, { seconds: 1800 });
    assert.equal((await administrative("session.idle.set", { seconds: "43201" })).status, 400);
    await assert.rejects(backend.adminOperation("session.idle.set", { seconds: "43201" }, accountSession),
      upstream(400, "invalid_input"));
    assert.deepEqual((await administrative("session.idle.set", { seconds: "43200" })).json.data, { seconds: 43200 });
    assert.deepEqual(await backend.adminOperation("session.idle.set", { seconds: "1800" }, accountSession), { seconds: 1800 });
    const dormantToken = "f".repeat(64);
    await root.execute("INSERT INTO dc24h_sessions (token,account_id,revision,issued_at,seen_at,expires_at) " +
      "SELECT UNHEX(?),account_id,revision,issued_at-61000,seen_at-61000,expires_at-61000 FROM dc24h_sessions WHERE token=UNHEX(?)",
      [stage4SessionDigest(dormantToken), accountSession]);
    assert.deepEqual((await administrative("session.idle.set", { seconds: "60" })).json.data, { seconds: 60 });
    assert.equal((await owner.request("session")).json.expires_in, 60);
    assert.deepEqual(await backend.adminOperation("session.idle.get", {}, accountSession), { seconds: 60 });
    assert.equal(await db.session(dormantToken), null);
    assert.deepEqual(await backend.adminOperation("session.idle.set", { seconds: "1800" }, accountSession), { seconds: 1800 });
    assert.equal(await db.session(dormantToken), null);
    await assert.rejects(backend.adminOperation("session.idle.get", {}, stage4SessionDigest(dormantToken)),
      upstream(401, "unauthorized"));

    const second = browser("192.0.2.11");
    assert.equal((await second.send("login/send", login)).status, 200);
    assert.equal(messages.at(-1)?.email, adminEmail);
    time += 300_001;
    assert.equal((await second.request("login/verify", { code: messages.at(-1)!.code })).status, 403);
    assert.equal((await second.send("login/send", login)).status, 200);
    let code = messages.at(-1)!.code;
    let invalid = code === "11111111" ? "22222222" : "11111111";
    for (let guess = 0; guess < 5; guess++)
      assert.equal((await second.request("login/verify", { code: invalid })).status, 403);
    assert.equal((await second.request("login/verify", { code })).status, 403);
    assert.equal((await second.send("login/send", login)).status, 200);
    code = messages.at(-1)!.code;
    const concurrent = await Promise.all([second.request("login/verify", { code }), second.request("login/verify", { code })]);
    assert.deepEqual(concurrent.map(r => r.status).sort(), [200, 403]);
    assert.equal((await ownerBegin()).status, 200);
    assert.equal((await owner.request("login/verify", { code: messages.at(-1)!.code })).status, 200);
    assert.equal((await owner.request("session")).status, 200);
    const secondDigest = stage4SessionDigest(second.cookies.get("__Host-dc24h_stage4_session")!);
    // The test gateway's clock is ahead after the OTP expiry simulation.
    await root.execute("UPDATE dc24h_sessions SET seen_at=? WHERE token=UNHEX(?)",
      [Date.now(), secondDigest]);
    assert.equal((await second.request("password/change", { password: nextPassword }, false)).status, 403);
    assert.equal((await second.request("password/change", { password: adminPassword })).status, 403);
    assert.equal((await owner.request("session")).status, 200);
    assert.equal((await second.request("password/change", { password: nextPassword })).status, 200);
    assert.equal((await second.request("session")).status, 401);
    assert.equal((await owner.request("session")).status, 401);

    const simulatedTime = time;
    time = Date.now();
    const user = browser("192.0.2.12");
    const accountDetails = { username: "SignupFixture", email: "signup@example.test", password: "A new fixture password 73!" };
    const signup = { ...accountDetails, termsVersion: registrationTermsVersion };
    const beforeSignup = messages.length;
    for (const data of [accountDetails, { ...accountDetails, termsVersion: false }, { ...accountDetails, termsVersion: "0" }]) {
      assert.deepEqual(await user.send("register/send", data), { status: 400, json: { error: "terms_required" } });
    }
    assert.equal(messages.length, beforeSignup);
    assert.equal(await count("SELECT COUNT(*) n FROM dc24h_registrations"), 0);
    assert.equal((await user.send("register/send", { ...signup, role: "owner" })).status, 400);
    const deliveredToOwner = messages.length;
    assert.equal((await user.send("register/send", { ...signup, email: adminEmail.toUpperCase() })).status, 200);
    assert.equal(await count("SELECT COUNT(*) n FROM dc24h_registrations"), 0);
    assert.equal(messages.length, deliveredToOwner);
    assert.equal((await user.send("register/send", signup)).status, 200);
    await delay(50);
    assert.equal(messages.at(-1)?.email, signup.email);
    code = messages.at(-1)!.code;
    assert.equal(await count("SELECT COUNT(*) n FROM dc24h_accounts WHERE name='SignupFixture'"), 0);
    assert.equal((await user.request("register/verify", { code: wrong === code ? "88888888" : wrong })).status, 403);
    assert.equal((await user.request("register/verify", { code })).status, 200);
    const [acceptance] = await root.query("SELECT d.terms_version,d.terms_accepted_at FROM dc24h_audit d " +
      "JOIN dc24h_accounts a ON a.id=d.account_id WHERE a.name=? AND d.event='register'", [signup.username]) as
      { terms_version: string; terms_accepted_at: bigint }[];
    assert.equal(acceptance?.terms_version, registrationTermsVersion);
    assert.equal(Number(acceptance?.terms_accepted_at), time);
    assert.equal((await user.request("session")).status, 401);
    const delivered = messages.length;
    assert.equal((await user.send("register/send", { ...signup, username: "OtherFixture" })).status, 200);
    assert.equal((await user.send("register/send", signup)).status, 429);
    assert.equal(messages.length, delivered);

    const legacy = browser("192.0.2.21");
    const legacySignup = { ...signup, username: "LegacySignup", email: "legacy-signup@example.test" };
    assert.equal((await legacy.send("register/send", legacySignup)).status, 200);
    const pending = "SELECT COUNT(*) n FROM dc24h_registrations r JOIN dc24h_challenges c ON c.ticket=r.ticket " +
      "WHERE r.username='LegacySignup' AND c.delivered=TRUE";
    for (let i = 0; i < 50 && await count(pending) === 0; i++) await delay(20);
    assert.equal(await count(pending), 1);
    assert.equal(messages.at(-1)?.email, legacySignup.email);
    await root.execute("UPDATE dc24h_registrations SET terms_version=NULL WHERE username=?", [legacySignup.username]);
    assert.deepEqual(await legacy.request("register/verify", { code: messages.at(-1)!.code }),
      { status: 403, json: { error: "code_refused" } });
    assert.equal(await count("SELECT COUNT(*) n FROM dc24h_accounts WHERE name='LegacySignup'"), 0);
    assert.equal((await legacy.send("register/send", legacySignup)).status, 200);
    for (let i = 0; i < 50 && await count(pending) === 0; i++) await delay(20);
    assert.equal(await count(pending), 1);

    const userLogin = { username: signup.username, password: signup.password };
    assert.equal((await user.send("login/send", userLogin)).status, 200);
    assert.equal((await user.request("login/verify", { code: messages.at(-1)!.code })).json.role, "registered");
    assert.equal((await user.request("summary")).status, 403);
    assert.equal((await user.request("admin", { operation: "accounts.list", after: "0" })).status, 403);
    assert.equal((await user.request("admin", { operation: "bans.list", after: "0", state: "all" })).status, 403);
    assert.equal((await user.request("admin", { operation: "audit.list", after: "0" })).status, 403);
    assert.equal((await user.request("admin", { operation: "session.idle.set", seconds: "1" })).status, 403);
    assert.equal((await user.request("hub/status")).status, 403);
    assert.equal((await user.request("tls/renewal")).status, 403);
    assert.equal((await user.request("tls/renewal", { enabled: true })).status, 403);
    const registeredSession = stage4SessionDigest(user.cookies.get("__Host-dc24h_stage4_session")!);
    await assert.rejects(backend.tlsRenewal("enable", registeredSession), upstream(403, "forbidden"));
    const resetPath = "password/reset/send";
    const confirmPath = "password/reset/confirm";
    const requester = browser("192.0.2.19");
    const otherBrowser = browser("192.0.2.20");
    const recoveredPassword = "Replacement member passphrase 82!";
    const resetAccount = { username: signup.username };
    const resetCount = "SELECT COUNT(*) n FROM dc24h_password_resets";
    const waitForResets = async (total: number, stored: number) => {
      for (let attempt = 0; attempt < 100; attempt++) {
        if (resetLinks.length === total && await count(resetCount + " WHERE delivered=TRUE") === stored &&
            await count(resetCount) === stored) return;
        await delay(20);
      }
      assert.fail("Password reset delivery state did not settle");
    };
    const receivedToken = (index: number) => {
      const { email, link } = resetLinks[index]!;
      const url = new URL(link);
      assert.equal(email, signup.email);
      assert.equal(url.origin, origin);
      assert.equal(url.pathname, "/");
      assert.equal(url.search, "");
      assert.match(url.hash, /^#password-reset=[0-9a-f]{64}$/);
      return url.hash.slice("#password-reset=".length);
    };
    assert.equal((await requester.request(resetPath, resetAccount, false)).status, 403);
    assert.equal((await requester.send(resetPath, { ...resetAccount, email: "wrong@example.test" })).status, 400);
    const unknownReset = await requester.send(resetPath, { username: "AbsentFixture" });
    assert.deepEqual(unknownReset, { status: 202, json: { schema: 1, accepted: true } });
    const unmanagedReset = await requester.send(resetPath, { username: "ManagedFixture" });
    assert.deepEqual(unmanagedReset, unknownReset);

    smtpWorks = false;
    assert.deepEqual(await requester.send(resetPath, resetAccount), unknownReset);
    await waitForResets(1, 0);
    const failedToken = receivedToken(0);
    assert.equal((await otherBrowser.send(confirmPath, { token: failedToken, password: recoveredPassword })).status, 403);
    smtpWorks = true;

    assert.deepEqual(await requester.send(resetPath, resetAccount), unknownReset);
    await waitForResets(2, 1);
    const expiredToken = receivedToken(1);
    await root.execute("UPDATE dc24h_password_resets SET expires_at=created_at-1, created_at=created_at-900000");
    assert.equal((await otherBrowser.send(confirmPath, { token: expiredToken, password: recoveredPassword })).status, 403);
    await db.clean();

    assert.equal((await requester.send(resetPath, resetAccount)).status, 202);
    await waitForResets(3, 1);
    const token = receivedToken(2);
    const [storedReset] = await root.execute("SELECT token FROM dc24h_password_resets") as { token: Buffer }[];
    assert.deepEqual(storedReset?.token, createHash("sha256").update(token).digest());
    const resetProof = { token, password: recoveredPassword };
    assert.equal((await otherBrowser.request(confirmPath, resetProof, false)).status, 403);
    assert.equal((await otherBrowser.send(confirmPath, { ...resetProof, password: "short" })).status, 400);
    assert.equal((await user.request("session")).status, 200);
    const resets = await Promise.all([requester.send(confirmPath, resetProof), otherBrowser.send(confirmPath, resetProof)]);
    assert.deepEqual(resets.map(result => result.status).sort(), [200, 403]);
    assert.equal(await count(resetCount), 0);
    assert.equal((await otherBrowser.send(confirmPath, resetProof)).status, 403);
    assert.equal((await otherBrowser.request("session")).status, 401);
    assert.equal((await user.request("session")).status, 401);
    assert.equal((await user.send("login/send", userLogin)).status, 403);
    assert.equal((await user.send("login/send", { ...userLogin, password: recoveredPassword })).status, 200);
    assert.equal((await user.request("login/verify", { code: messages.at(-1)!.code })).json.role, "registered");

    time = simulatedTime + 300_001;
    const replacement = { ...login, password: nextPassword };
    assert.equal((await owner.send("login/send", replacement)).status, 200);
    assert.equal((await owner.request("login/verify", { code: messages.at(-1)!.code })).status, 200);
    assert.equal((await second.send("login/send", replacement)).status, 200);
    assert.equal((await second.request("login/verify", { code: messages.at(-1)!.code })).status, 200);
    assert.equal((await owner.request("sessions/revoke", {})).status, 200);
    assert.equal((await second.request("session")).status, 401);
    assert.equal((await owner.send("login/send", replacement)).status, 200);
    assert.equal((await owner.request("login/verify", { code: messages.at(-1)!.code })).status, 200);
    const staleToken = owner.cookies.get("__Host-dc24h_stage4_session")!;
    const beforeRoleChange = await db.session(staleToken);
    assert(beforeRoleChange);
    const sessionTimes = () => root.execute("SELECT seen_at,expires_at FROM dc24h_sessions WHERE token=UNHEX(?)",
      [stage4SessionDigest(staleToken)]);
    const originalTimes = await sessionTimes();
    await root.execute("UPDATE dc24h_accounts SET revision=revision+1,role='administrator' WHERE name='Owner'");
    time++;
    assert.equal(await db.touch(staleToken, beforeRoleChange.identity), null);
    assert.deepEqual(await sessionTimes(), originalTimes);
    assert.equal((await owner.request("session")).status, 401);
    time += 300_001;
    const administrator = browser("192.0.2.13");
    assert.equal((await administrator.send("login/send", replacement)).status, 200);
    assert.equal((await administrator.request("login/verify", { code: messages.at(-1)!.code })).json.role, "administrator");
    assert.equal((await administrator.request("summary")).status, 200);
    // Restore the synthetic owner role before the separate backup/restore test.
    await root.execute("UPDATE dc24h_accounts SET revision=revision+1,role='owner' WHERE name='Owner'");
    assert.equal((await administrator.request("session")).status, 401);

    const limited = browser("192.0.2.14");
    const undelivered = messages.length;
    for (let attempt = 0; attempt < 4; attempt++)
      assert.equal((await limited.send("login/send", { username: "LimitedFixture", password: "Wrong fixture password" })).status, 403);
    assert.equal((await limited.send("login/send", { username: "LimitedFixture", password: "Wrong fixture password" })).status, 429);
    assert.equal(messages.length, undelivered);

    time += 600_001;
    const idle = browser("192.0.2.16");
    const active = browser("192.0.2.17");
    for (const client of [idle, active]) {
      assert.equal((await client.send("login/send", replacement)).status, 200);
      assert.equal((await client.request("login/verify", { code: messages.at(-1)!.code })).status, 200);
    }
    const issued = time;
    time = issued + 1_799_999;
    assert.equal((await active.request("session")).status, 200);
    time = issued + 1_800_000;
    assert.equal((await idle.request("session")).status, 401);
    // Activity renews the deadline beyond the former ten-minute absolute cap.
    time = issued + 3_599_998;
    assert.equal((await active.request("session")).status, 200);
    time += 1_800_000;
    assert.equal((await active.request("session")).status, 401);

    const resend = browser("192.0.2.18");
    const deliveredBefore = messages.length;
    for (let attempt = 0; attempt < 4; attempt++)
      assert.equal((await resend.send("login/send", replacement)).status, 200);
    assert.equal((await resend.request("login/verify", { code: messages.at(-1)!.code })).status, 200);
    assert.equal((await resend.request("logout", {})).status, 200);
    assert.equal((await resend.request("session")).status, 401);
    assert.equal((await resend.send("login/send", replacement)).status, 429);
    assert.equal(messages.length, deliveredBefore + 4);
    await db.clean();
  } finally {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    await Promise.all([db.close(), app.end(), root.end()]);
  }
});
