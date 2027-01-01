import type { Connection } from "mariadb";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { publicBackend } from "../server/public-backend.ts";
import { openStage4Store, registrationTermsVersion, stage4SessionDigest } from "../server/stage4-store.ts";
import { stage4FixtureBrowser } from "./stage4-mariadb-browser.ts";

export async function verifyRegistrationAndReset({
  browser, root, count, backend, db, adminEmail, messages, resetLinks, wrong, time, origin, upstream, setSmtpWorks,
}: {
  browser: (ip: string) => ReturnType<typeof stage4FixtureBrowser>;
  root: Connection;
  count: (sql: string) => Promise<number>;
  backend: ReturnType<typeof publicBackend>;
  db: ReturnType<typeof openStage4Store>;
  adminEmail: string;
  messages: Array<{ email: string; code: string }>;
  resetLinks: Array<{ email: string; link: string }>;
  wrong: string;
  time: number;
  origin: string;
  upstream: (status: number, code: string) => (error: unknown) => boolean;
  setSmtpWorks: (works: boolean) => void;
}) {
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
  const code = messages.at(-1)!.code;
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

  setSmtpWorks(false);
  assert.deepEqual(await requester.send(resetPath, resetAccount), unknownReset);
  await waitForResets(1, 0);
  const failedToken = receivedToken(0);
  assert.equal((await otherBrowser.send(confirmPath, { token: failedToken, password: recoveredPassword })).status, 403);
  setSmtpWorks(true);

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
}
